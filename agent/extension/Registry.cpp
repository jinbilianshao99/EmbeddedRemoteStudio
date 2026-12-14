#include "Registry.hpp"

namespace studio {
namespace {
std::vector<ExtensionFactory>& factories() {
    static std::vector<ExtensionFactory> table;
    return table;
}
}
Registration::Registration(ExtensionFactory factory) { factories().push_back(factory); }
const std::vector<ExtensionFactory>& extensionFactories() { return factories(); }
}

// Only explicitly included, compiled-in modules can register handlers.
#include "Gpio.hpp"
