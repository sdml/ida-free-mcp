#pragma once

#include "rename_common.h"

#include <string>
#include <vector>

namespace pseudocode_identity {

struct FunctionHeader {
    std::string name;
    ea_t start_ea = BADADDR;
    std::string short_name;
};

inline bool headers_match(const FunctionHeader& listed,
                          const FunctionHeader& expected) {
    if (listed.start_ea != BADADDR && expected.start_ea != BADADDR) {
        return listed.start_ea == expected.start_ea;
    }
    if (listed.name.empty()) return false;

    const auto matches_name = [&](const std::string& name) {
        if (name.empty()) return false;
        if (listed.name == name) return true;
        if (name.front() == '_' && name.compare(1, std::string::npos, listed.name) == 0) {
            return true;
        }
        const auto scope = name.rfind("::");
        return scope != std::string::npos
            && name.compare(scope + 2, std::string::npos, listed.name) == 0;
    };
    return matches_name(expected.name) || matches_name(expected.short_name);
}

/// Distinct decompile/open failure codes. Messages must include the code,
/// widget titles, and the first listing lines — never a generic identity
/// failure without that context.
inline constexpr const char* kCodeActionRejected =
    "hx_genpseudo_rejected";
inline constexpr const char* kCodeIdentityMismatch =
    "identity_mismatch";
inline constexpr const char* kCodeNotDisassembly =
    "current_widget_not_disassembly";
inline constexpr const char* kCodeNotTargetPseudocode =
    "current_widget_not_target_pseudocode";

enum class ListingKind {
    none,
    requested,
    callee,
    /// Hex-Rays showed a tiny unique-callee wrapper under a different
    /// prototype name and no `//----- (ADDR) -----` banner.
    wrapper,
};

struct ListingClassification {
    ListingKind kind = ListingKind::none;
    FunctionHeader header;
};

/// Parse the first Hex-Rays function header from a visible listing.
/// Identity is the prototype name and/or `//----- (ADDR) -----` banner,
/// never a callee name that merely appears in the body.
FunctionHeader parse_first_header(const rename_tool::PseudocodeDocument& document);

/// True only when the visible listing's function header is this function.
bool listing_displays_function(
    const rename_tool::PseudocodeDocument& document,
    const std::string& function_name,
    ea_t function_address);

/// Classify a visible listing as the requested function, one of its call
/// targets, a unique-callee wrapper under a different prototype name, or
/// neither. A callee name that merely appears in a larger body is not a
/// callee or wrapper listing.
ListingClassification classify_listing(
    const rename_tool::PseudocodeDocument& document,
    const FunctionHeader& requested,
    const std::vector<FunctionHeader>& callees);

/// If the listing is a simple wrapper whose body is one call (optionally
/// assigned or returned), return that callee identifier. Otherwise empty.
std::string simple_wrapper_callee_name(
    const rename_tool::PseudocodeDocument& document);

/// First visible listing lines for failure diagnostics.
std::vector<std::string> first_listing_lines(
    const rename_tool::PseudocodeDocument& document,
    size_t max_lines = 8);

/// Human-readable generation failure. Always starts with `code` and includes
/// the requested function, widget titles, and listing preview.
std::string format_generation_error(
    const char* code,
    const FunctionHeader& requested,
    const std::string& current_widget,
    const std::vector<std::string>& widget_titles,
    const std::vector<std::string>& listing_preview,
    const std::string& detail = {});

} // namespace pseudocode_identity
