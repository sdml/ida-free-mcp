#pragma once

#include "rename_common.h"

#include <cstddef>
#include <string>

namespace pseudocode_area {

enum class Action {
    expand,
    collapse,
};

enum class Scope {
    item,
    declarations,
};

struct SubmitResult {
    bool submitted = false;
    std::string error;
};

class Backend {
public:
    virtual ~Backend() = default;

    virtual bool find_function(ea_t address, ea_t& function_address,
                               std::string& error) = 0;
    virtual bool open_pseudocode(
        ea_t function_address,
        rename_tool::PseudocodeDocument& document,
        std::string& error) = 0;
    virtual SubmitResult submit(
        Action action,
        Scope scope,
        size_t line,
        size_t column) = 0;
    virtual bool refresh_pseudocode(
        rename_tool::PseudocodeDocument& document,
        std::string& error) = 0;
};

/// Apply one collapse/expand request through an injectable IDA Free GUI
/// backend. Line and column inputs are one-based.
json apply(const json& item, Backend& backend);

/// MCP schema for the pseudocode_area tool.
json input_schema();

} // namespace pseudocode_area
