#include "command_templates.hpp"

#include <openssl/evp.h>
#include <algorithm>
#include <stdexcept>
#include <regex.h>

// Bounded POSIX EREs configured by the device administrator, never supplied
// by a request. No groups or backreferences: avoid recursive/repeated groups.
class DiagnosticPattern {
    regex_t pattern_{};
public:
    explicit DiagnosticPattern(const std::string& pattern) {
        if(pattern.empty() || pattern.size()>128 || pattern.find_first_of("()|")!=std::string::npos)
            throw std::runtime_error("Unsupported diagnostic pattern");
        unsigned repeatBudget=512;
        bool inClass=false;
        for(std::size_t i=0;i<pattern.size();++i) {
            if(pattern[i]=='\\' && i+1<pattern.size() && pattern[i+1]>='0' && pattern[i+1]<='9')
                throw std::runtime_error("Pattern backreferences are not supported");
            if(pattern[i]=='\\') { ++i; continue; }
            if(inClass) { if(pattern[i]==']') inClass=false; continue; }
            if(pattern[i]=='[') { inClass=true; continue; }
            if(i && std::string("*+?{").find(pattern[i])!=std::string::npos &&
               std::string("*+?}").find(pattern[i-1])!=std::string::npos)
                throw std::runtime_error("Stacked repetitions are not supported");
            if(pattern[i]=='{') {
                unsigned bound=0;
                while(++i<pattern.size() && pattern[i]!='}') {
                    const auto c=pattern[i];
                    if(c==',') {
                        if(bound>repeatBudget) throw std::runtime_error("Diagnostic pattern too complex");
                        repeatBudget-=bound;
                        bound=0;
                        continue;
                    }
                    if(c<'0' || c>'9' || (bound=10*bound+unsigned(c-'0'))>256)
                        throw std::runtime_error("Invalid diagnostic repetition bound");
                }
                if(i==pattern.size() || bound>repeatBudget) throw std::runtime_error("Diagnostic pattern too complex");
                repeatBudget-=bound;
            }
        }
        const auto full="^("+pattern+")$";
        if(regcomp(&pattern_,full.c_str(),REG_EXTENDED|REG_NOSUB)!=0)
            throw std::runtime_error("Invalid diagnostic pattern");
    }
    ~DiagnosticPattern() { regfree(&pattern_); }
    DiagnosticPattern(const DiagnosticPattern&)=delete;
    DiagnosticPattern& operator=(const DiagnosticPattern&)=delete;
    bool accepts(const std::string& input) const {
        return regexec(&pattern_,input.c_str(),0,nullptr,0)==0;
    }
};

namespace {
void require(bool condition,const char* error) { if(!condition) throw std::runtime_error(error); }

std::string value(json_object* data,std::size_t maximum=256) {
    require(json_object_is_type(data,json_type_string) && json_object_get_string_len(data)<=int(maximum),
        "Expected a bounded command string");
    std::string result(json_object_get_string(data),json_object_get_string_len(data));
    require(result.find('\0')==std::string::npos,"Command argument contains an invalid byte");
    return result;
}

std::string member(json_object* data,const char* key,std::size_t maximum=256) {
    return value(json_object_object_get(data,key),maximum);
}

bool identifier(const std::string& value) {
    return !value.empty() && value.find_first_not_of(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")==std::string::npos;
}

std::vector<std::string> strings(json_object* array,std::size_t maximum) {
    if(!array) return {};
    require(json_object_is_type(array,json_type_array) && json_object_array_length(array)<=maximum,
        "Invalid command list");
    std::vector<std::string> result;
    for(std::size_t i=0;i<json_object_array_length(array);++i) result.push_back(value(json_object_array_get_idx(array,i)));
    return result;
}

void field(json_object* object,const char* key,const std::string& text) {
    json_object_object_add(object,key,json_object_new_string_len(text.data(),text.size()));
}
}

std::vector<DiagnosticTemplate> readCommandTemplates(json_object* config) {
    std::vector<DiagnosticTemplate> result;
    for(const auto& item:std::vector<std::vector<std::string>>{
            {"uname","内核与架构","/bin/uname","-a"},
            {"uptime","运行时间和负载","/usr/bin/uptime"},
            {"df","文件系统容量","/bin/df","-h"}}) {
        DiagnosticTemplate entry;
        entry.id=item[0];
        entry.label=item[1];
        entry.executable=item[2];
        entry.fixed.assign(item.begin()+3,item.end());
        result.push_back(std::move(entry));
    }
    auto configured=config?json_object_object_get(config,"templates"):nullptr;
    if(!configured) return result;
    require(json_object_is_type(configured,json_type_array) && json_object_array_length(configured)<=16,
        "Expected up to sixteen configurable command templates");
    for(std::size_t i=0;i<json_object_array_length(configured);++i) {
        auto row=json_object_array_get_idx(configured,i);
        DiagnosticTemplate item;
        item.id=member(row,"id",48);
        item.label=member(row,"label",128);
        item.executable=member(row,"executable",1024);
        require(identifier(item.id) && !item.label.empty() && !item.executable.empty() && item.executable.front()=='/',
            "Invalid command template identifier or executable path");
        require(std::none_of(result.begin(),result.end(),[&](const DiagnosticTemplate& old){return old.id==item.id;}),
            "Duplicate command template identifier");
        item.fixed=strings(json_object_object_get(row,"fixed"),16);
        auto parameters=json_object_object_get(row,"parameters");
        if(parameters) {
            require(json_object_is_type(parameters,json_type_array) && json_object_array_length(parameters)<=8,
                    "Expected up to eight command parameters");
            for(std::size_t j=0;j<json_object_array_length(parameters);++j) {
                auto detail=json_object_array_get_idx(parameters,j);
                DiagnosticParameter param;
                param.name=member(detail,"name",48);
                param.type=member(detail,"type",16);
                require(identifier(param.name) && std::none_of(item.parameters.begin(),item.parameters.end(),
                    [&](const DiagnosticParameter& old){return old.name==param.name;}),"Invalid or duplicate parameter name");
                json_object* required=nullptr;
                if(json_object_object_get_ex(detail,"required",&required)) {
                    require(json_object_is_type(required,json_type_boolean),"Expected boolean required flag");
                    param.required=json_object_get_boolean(required);
                }
                // Positional argv has no holes. Only a suffix may be omitted.
                require(item.parameters.empty() || item.parameters.back().required || !param.required,
                    "Optional parameters must follow required parameters");
                json_object* pattern=nullptr;
                if(json_object_object_get_ex(detail,"pattern",&pattern)) {
                    require(param.type=="string" || param.type=="path","pattern requires a string or path");
                    param.pattern=value(pattern,128);
                    param.compiled=std::make_shared<DiagnosticPattern>(param.pattern);
                }
                if(param.type=="integer") {
                    auto min=json_object_object_get(detail,"min");
                    auto max=json_object_object_get(detail,"max");
                    require(json_object_is_type(min,json_type_int) && json_object_is_type(max,json_type_int),
                            "Integer parameter requires bounds");
                    param.minimum=json_object_get_int64(min);
                    param.maximum=json_object_get_int64(max);
                    require(param.minimum>=-1000000 && param.maximum<=1000000 && param.maximum>=param.minimum,
                        "Invalid integer parameter bounds");
                } else if(param.type=="enum") {
                    param.allowed=strings(json_object_object_get(detail,"values"),16);
                    require(!param.allowed.empty(),"Enum parameter requires values");
                } else require(param.type=="path" || param.type=="string" || param.type=="boolean",
                               "Unsupported command parameter type");
                item.parameters.push_back(std::move(param));
            }
        }
        result.push_back(std::move(item));
    }
    return result;
}

json_object* describeCommands(const std::vector<DiagnosticTemplate>& templates) {
    auto result=json_object_new_array();
    for(const auto& item:templates) {
        auto row=json_object_new_object();
        json_object_array_add(result,row);
        field(row,"id",item.id);
        field(row,"label",item.label);
        auto parameters=json_object_new_array();
        json_object_object_add(row,"parameters",parameters);
        for(const auto& param:item.parameters) {
            auto entry=json_object_new_object();
            json_object_array_add(parameters,entry);
            field(entry,"name",param.name);
            field(entry,"type",param.type);
            json_object_object_add(entry,"required",json_object_new_boolean(param.required));
            if(!param.pattern.empty()) field(entry,"pattern",param.pattern);
            if(param.type=="integer") {
                json_object_object_add(entry,"min",json_object_new_int64(param.minimum));
                json_object_object_add(entry,"max",json_object_new_int64(param.maximum));
            }
            if(param.type=="enum") {
                auto values=json_object_new_array();
                for(const auto& text:param.allowed)
                    json_object_array_add(values,json_object_new_string_len(text.data(),text.size()));
                json_object_object_add(entry,"values",values);
            }
        }
    }
    return result;
}

DiagnosticInvocation resolveCommand(const std::vector<DiagnosticTemplate>& templates,const std::string& id,json_object* arguments) {
    auto found=std::find_if(templates.begin(),templates.end(),[&](const DiagnosticTemplate& item){return item.id==id;});
    require(found!=templates.end(),"Unknown diagnostic command");
    require(!arguments || (json_object_is_type(arguments,json_type_object) &&
            json_object_object_length(arguments)<=int(found->parameters.size())),"Invalid diagnostic arguments");
    bool omitted=false;
    std::size_t provided=0;
    DiagnosticInvocation invocation;
    invocation.executable=found->executable;
    invocation.arguments=found->fixed;
    for(const auto& parameter:found->parameters) {
        json_object* arg=nullptr;
        if(!arguments || !json_object_object_get_ex(arguments,parameter.name.c_str(),&arg)) {
            require(!parameter.required,"Missing required diagnostic argument");
            omitted=true;
            continue;
        }
        require(!omitted,"Cannot skip an earlier positional argument");
        ++provided;
        if(parameter.type=="integer") {
            require(json_object_is_type(arg,json_type_int) && json_object_get_int64(arg)>=parameter.minimum &&
                    json_object_get_int64(arg)<=parameter.maximum,"Command integer out of range");
            invocation.arguments.push_back(std::to_string(json_object_get_int64(arg)));
        } else if(parameter.type=="boolean") {
            require(json_object_is_type(arg,json_type_boolean),"Expected command boolean argument");
            invocation.arguments.emplace_back(json_object_get_boolean(arg)?"true":"false");
        } else {
            auto text=value(arg);
            if(parameter.type=="string" || parameter.type=="path") {
                require(!text.empty() && std::none_of(text.begin(),text.end(),[](unsigned char c) {
                    return c<0x20 || c==0x7f;
                }),"Empty or invalid control character in diagnostic input");
                require(text.front()!='-' || (!found->fixed.empty() && found->fixed.back()=="--"),
                        "A diagnostic value must not introduce a command option");
                require(!parameter.compiled || parameter.compiled->accepts(text),"Diagnostic argument does not match configured format");
            }
            if(parameter.type=="path") require(text.front()=='/',"Expected an absolute command path");
            if(parameter.type=="enum") require(std::find(parameter.allowed.begin(),parameter.allowed.end(),text)!=parameter.allowed.end(),
                                              "Command argument is outside its enum");
            invocation.arguments.push_back(std::move(text));
        }
    }
    require(!arguments || provided==std::size_t(json_object_object_length(arguments)),
            "Unknown diagnostic argument");
    std::string canonical=invocation.executable;
    for(const auto& argument:invocation.arguments) { canonical+='\0'; canonical+=argument; }
    unsigned char digest[32];
    unsigned size=0;
    require(EVP_Digest(canonical.data(),canonical.size(),digest,&size,EVP_sha256(),nullptr)==1 && size==sizeof(digest),
            "Cannot identify command arguments");
    const char hex[]="0123456789abcdef";
    for(auto byte:digest) { invocation.signature+=hex[byte>>4]; invocation.signature+=hex[byte&15]; }
    return invocation;
}
