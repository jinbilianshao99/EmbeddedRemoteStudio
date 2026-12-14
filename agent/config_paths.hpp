#pragma once

#include <json-c/json.h>
#include <string>
#include <vector>
#include <stdexcept>
#include <algorithm>

// A missing key inherits the documented default. An explicit null, empty
// whitelist, malformed array or relative entry must never widen that policy.
inline std::vector<std::string> policyPaths(json_object* files,const char* key,bool whitelist) {
    json_object* value=nullptr;
    if(!files || !json_object_object_get_ex(files,key,&value))
        return whitelist?std::vector<std::string>{"/"}:std::vector<std::string>{};
    const auto fail=[&]{throw std::runtime_error(std::string("Invalid file_service.")+key+
        ": expected up to 128 absolute paths without dot segments");};
    if(!json_object_is_type(value,json_type_array) || json_object_array_length(value)>128 ||
       (whitelist && !json_object_array_length(value))) fail();
    std::vector<std::string> paths;
    for(std::size_t i=0;i<json_object_array_length(value);++i) {
        auto item=json_object_array_get_idx(value,i);
        if(!json_object_is_type(item,json_type_string)) fail();
        std::string path(json_object_get_string(item),json_object_get_string_len(item));
        if(path.empty() || path[0]!='/' || path.size()>=4096 || path.find('\0')!=std::string::npos ||
           path.find("//")!=std::string::npos || (path+"/").find("/./")!=std::string::npos ||
           (path+"/").find("/../")!=std::string::npos) fail();
        if(path.size()>1 && path.back()=='/') path.pop_back();
        if(std::find(paths.begin(),paths.end(),path)==paths.end()) paths.push_back(path);
    }
    return paths;
}
