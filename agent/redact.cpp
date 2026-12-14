#include "redact.hpp"
#include <algorithm>
#include <cctype>

namespace {
bool identifier(unsigned char c) {
    return std::isalnum(c) || c=='_' || c=='-';
}
bool sensitive(std::string key) {
    std::transform(key.begin(),key.end(),key.begin(),[](unsigned char c){return std::tolower(c);});
    const auto last=key.find_last_of("_-");
    if(last!=std::string::npos) key.erase(0,last+1);
    return key=="token" || key=="ticket" || key=="password" || key=="credential" || key=="secret";
}
}

// Preserve field names and quoting while consuming the complete escaped value.
std::string redact(const std::string& message) {
    const auto size=message.size();
    std::string output;
    std::size_t copy=0,i=0;
    while(i<size) {
        if(!identifier(message[i])) { ++i; continue; }
        const auto key=i;
        while(i<size && identifier(message[i])) ++i;
        if(!sensitive(message.substr(key,i-key))) continue;
        if(i<size && (message[i]=='"' || message[i]=='\'')) ++i;
        const auto delimiter=i;
        while(i<size && std::isspace(static_cast<unsigned char>(message[i]))) ++i;
        if(i<size && (message[i]=='=' || message[i]==':')) {
            ++i;
            while(i<size && std::isspace(static_cast<unsigned char>(message[i]))) ++i;
        } else if(i==delimiter) continue;
        if(i==size) break;
        const char quote=(message[i]=='"' || message[i]=='\'')?message[i++]:0;
        output.append(message,copy,i-copy);
        output+="***";
        if(quote) {
            while(i<size && message[i]!=quote) {
                if(message[i]=='\\' && i+1<size) ++i;
                ++i;
            }
        } else {
            // Nested credentials and malformed containers must never leak a suffix.
            if(message[i]=='{' || message[i]=='[') return output;
            while(i<size && !std::isspace(static_cast<unsigned char>(message[i])) &&
                  message[i]!=',' && message[i]!='}' && message[i]!='&') ++i;
        }
        copy=i;
    }
    output.append(message,copy,std::string::npos);
    return output;
}
