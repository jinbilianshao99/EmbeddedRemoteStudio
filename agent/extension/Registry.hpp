#pragma once
#include "IDeviceExtension.h"
#include <json-c/json.h>
#include <memory>
#include <vector>

namespace studio {
using ExtensionFactory=std::unique_ptr<IDeviceExtension>(*)(json_object*);
const std::vector<ExtensionFactory>& extensionFactories();
struct Registration {
    explicit Registration(ExtensionFactory factory);
};
}
