#pragma once

#include "../utils.h"

#include <cstddef>
#include <functional>
#include <string>
#include <vector>

namespace rename_tool {

struct PseudocodeDocument {
    std::vector<std::string> lines;
};

struct IdentifierLocation {
    size_t line = 0;
    size_t column = 0;
    bool declaration = false;
};

enum class IdentifierLookupStatus {
    found,
    missing,
    ambiguous,
};

struct IdentifierLookup {
    IdentifierLookupStatus status = IdentifierLookupStatus::missing;
    IdentifierLocation location;
    size_t occurrence_count = 0;
    size_t declaration_count = 0;
};

/// IDA Free local renames are submitted through the pseudocode widget.
enum class RenameSubmitStatus {
    submitted,
    action_unavailable,
    dialog_not_found,
    dialog_rejected,
};

struct RenameSubmitResult {
    RenameSubmitStatus status = RenameSubmitStatus::action_unavailable;
    std::string error;
};

class PseudocodeLocalBackend {
public:
    virtual ~PseudocodeLocalBackend() = default;

    virtual void report_stage(const std::string&,
                              const std::string&) {}
    virtual bool find_function(ea_t address, ea_t& function_address,
                               std::string& error) = 0;
    virtual bool is_valid_identifier(const std::string& name) = 0;
    virtual bool open_pseudocode(ea_t function_address,
                                 PseudocodeDocument& document,
                                 std::string& error) = 0;
    virtual RenameSubmitResult submit_rename(
        const IdentifierLocation& location,
        const std::string& name) = 0;
    virtual bool wait_for_refresh(PseudocodeDocument& document,
                                  std::string& error) = 0;
    virtual bool regenerate_pseudocode(ea_t function_address,
                                   PseudocodeDocument& document,
                                   std::string& error) = 0;
};

using RenameItemHandler =
    std::function<json(const json& item, size_t item_index)>;
using RenameItemCleanup = std::function<void(
    const std::string& category,
    const json& item,
    size_t item_index)>;

struct RenameBatchHandlers {
    RenameItemHandler func;
    RenameItemHandler data;
    RenameItemHandler enum_type;
    RenameItemHandler enum_member;
    RenameItemHandler struct_member;
    RenameItemHandler stack;
    RenameItemHandler local;
    RenameItemCleanup after_item;
};

/// Execute a validated unified rename batch. Object, array, and null category
/// forms remain supported for backward compatibility.
json execute_batch(const json& params, const RenameBatchHandlers& handlers);

/// Return true for a portable C/C++ identifier accepted by the preflight
/// validator. The live backend performs IDA-specific validation as well.
bool is_valid_identifier(const std::string& name);

/// Locate an identifier in pseudocode. A unique declaration wins over any
/// number of uses; otherwise a single whole-identifier occurrence is accepted.
IdentifierLookup locate_identifier(const PseudocodeDocument& document,
                                   const std::string& name);

bool contains_identifier(const PseudocodeDocument& document,
                         const std::string& name);

/// Rename one pseudocode local through an injectable IDA Free GUI backend.
/// When defer_persistence is true, post-submit verification still occurs but
/// persistence verification (re-decompiling the function) is left to
/// finalize_local_persistence().
json rename_local_variable(const json& item,
                           PseudocodeLocalBackend& backend,
                           bool defer_persistence = false);

/// Re-decompile once per function and finalize every successful deferred
/// local result for that function. Internal pending markers are removed.
void finalize_local_persistence(json& local_results,
                                PseudocodeLocalBackend& backend);

/// MCP schema for the unified rename tool.
json input_schema();

} // namespace rename_tool
