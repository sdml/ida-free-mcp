#include <doctest.h>

#include "tools/pseudocode_identity.h"
#include "tools/rename_common.h"

#include <string>
#include <vector>

using rename_tool::PseudocodeDocument;

namespace {

PseudocodeDocument listing(std::initializer_list<const char*> lines) {
    PseudocodeDocument document;
    for (const char* line : lines) document.lines.emplace_back(line);
    return document;
}

} // namespace

TEST_SUITE("pseudocode listing identity") {

TEST_CASE("callee name in the body does not identify the listing") {
    const auto caller = listing({
        "//----- (00000000000D0F85) ----------------------------------------------------",
        "void __fastcall DecreaseTimersAndWaitTillNextFrame()",
        "{",
        "  SetTimersElem(1);",
        "  CheckTrigger();",
        "  DecTimeCountersAndCallItsFuncIf0();",
        "  TickGameState();",
        "}",
    });

    CHECK(pseudocode_identity::listing_displays_function(
        caller, "DecreaseTimersAndWaitTillNextFrame", 0xd0f85));
    CHECK(rename_tool::contains_identifier(caller, "SetTimersElem"));
    CHECK(rename_tool::contains_identifier(caller, "CheckTrigger"));
    CHECK(rename_tool::contains_identifier(caller, "DecTimeCountersAndCallItsFuncIf0"));
    CHECK(rename_tool::contains_identifier(caller, "TickGameState"));

    CHECK_FALSE(pseudocode_identity::listing_displays_function(
        caller, "SetTimersElem", 0x54910));
    CHECK_FALSE(pseudocode_identity::listing_displays_function(
        caller, "CheckTrigger", 0x54970));
    CHECK_FALSE(pseudocode_identity::listing_displays_function(
        caller, "DecTimeCountersAndCallItsFuncIf0", 0x67d71));
    CHECK_FALSE(pseudocode_identity::listing_displays_function(
        caller, "TickGameState", 0x678d0));
}

TEST_CASE("header name and banner address identify the requested function") {
    const auto callee = listing({
        "//----- (0000000000054910) ----------------------------------------------------",
        "int __fastcall SetTimersElem(int a1)",
        "{",
        "  return a1;",
        "}",
    });

    const auto header = pseudocode_identity::parse_first_header(callee);
    CHECK(header.name == "SetTimersElem");
    CHECK(header.start_ea == 0x54910);
    CHECK(pseudocode_identity::listing_displays_function(
        callee, "SetTimersElem", 0x54910));
}

TEST_CASE("banner address identifies the function when the prototype name differs") {
    const auto unnamed = listing({
        "//----- (0000000000054910) ----------------------------------------------------",
        "int __fastcall sub_54910(int a1)",
        "{",
        "  return a1;",
        "}",
    });

    CHECK(pseudocode_identity::listing_displays_function(
        unnamed, "SetTimersElem", 0x54910));
    CHECK_FALSE(pseudocode_identity::listing_displays_function(
        unnamed, "DecreaseTimersAndWaitTillNextFrame", 0xd0f85));
}

TEST_CASE("prototype name identifies the function when the banner is absent") {
    const auto no_banner = listing({
        "void __fastcall CheckTrigger()",
        "{",
        "  SetTimersElem(0);",
        "}",
    });

    CHECK(pseudocode_identity::listing_displays_function(
        no_banner, "CheckTrigger", 0x54970));
    CHECK_FALSE(pseudocode_identity::listing_displays_function(
        no_banner, "SetTimersElem", 0x54910));
}

TEST_CASE("prototype names can omit the Mach-O leading underscore") {
    const auto main = listing({"int __fastcall main()", "{", "}"});
    CHECK(pseudocode_identity::listing_displays_function(main, "main", 0x1000));
    CHECK(pseudocode_identity::listing_displays_function(main, "_main", 0x1000));
    CHECK_FALSE(pseudocode_identity::listing_displays_function(main, "__main", 0x1000));
    CHECK_FALSE(pseudocode_identity::listing_displays_function(main, "_domain", 0x1000));
}

TEST_CASE("a demangled short name identifies a bannerless C++ listing") {
    const pseudocode_identity::FunctionHeader requested{
        "_ZN3Foo3barEi", 0x1000, "Foo::bar"
    };
    const auto demangled = listing({"int Foo::bar(int value)", "{", "}"});
    const auto unqualified = listing({"int bar(int value)", "{", "}"});
    const auto wrong_address = listing({
        "//----- (00002000) -----", "int Foo::bar(int value)", "{", "}"
    });

    using pseudocode_identity::ListingKind;
    CHECK(pseudocode_identity::classify_listing(demangled, requested, {}).kind ==
          ListingKind::requested);
    CHECK(pseudocode_identity::classify_listing(unqualified, requested, {}).kind ==
          ListingKind::requested);
    CHECK(pseudocode_identity::classify_listing(wrong_address, requested, {}).kind ==
          ListingKind::none);
}

TEST_CASE("a banner alone is not populated pseudocode") {
    const auto header_only = listing({"//----- (00001000) -----", ""});
    CHECK_FALSE(pseudocode_identity::listing_displays_function(
        header_only, "main", 0x1000));
}

TEST_CASE("usercall decorations and C++ nested names still match the header") {
    const auto usercall = listing({
        "//----- (00000000000678D0) ----------------------------------------------------",
        "void __usercall TickGameState@<eax>(int a1@<ebx>)",
        "{",
        "}",
    });
    CHECK(pseudocode_identity::listing_displays_function(
        usercall, "TickGameState", 0x678d0));

    const auto method = listing({
        "void __thiscall IceKey::decrypt(IceKey *this, unsigned __int8 *block)",
        "{",
        "}",
    });
    CHECK(pseudocode_identity::listing_displays_function(
        method, "IceKey::decrypt", 0xa3a80));
}

TEST_CASE("8-digit Hex-Rays banners identify the function") {
    const auto listing32 = listing({
        "//----- (00054910) ----------------------------------------------------",
        "int __cdecl SetTimersElem(int a1)",
        "{",
        "}",
    });
    CHECK(pseudocode_identity::listing_displays_function(
        listing32, "SetTimersElem", 0x54910));
}

TEST_CASE("get_screen_ea analogue: a listing is not identified without its header") {
    const auto stale = listing({
        "//----- (00000000000D0F85) ----------------------------------------------------",
        "void __fastcall DecreaseTimersAndWaitTillNextFrame()",
        "{",
        "  SetTimersElem(1);",
        "}",
    });

    // jumpto() may have already moved the global screen EA to the callee.
    // The visible text is still the caller, so reuse must fail.
    CHECK_FALSE(pseudocode_identity::listing_displays_function(
        stale, "SetTimersElem", 0x54910));
}

TEST_CASE("unparseable listings do not match") {
    CHECK_FALSE(pseudocode_identity::listing_displays_function(
        listing({}), "SetTimersElem", 0x54910));
    CHECK_FALSE(pseudocode_identity::listing_displays_function(
        listing({"  SetTimersElem(1);", "  return;"}), "SetTimersElem", 0x54910));
}

TEST_CASE("a 6-insn wrapper listing is the requested function, not its callee") {
    const auto wrapper = listing({
        "//----- (000000000009B63E) ----------------------------------------------------",
        "void FadeInScreen()",
        "{",
        "  FadePalette(0, 4);",
        "}",
    });

    const pseudocode_identity::FunctionHeader requested{"FadeInScreen", 0x9b63e};
    const std::vector<pseudocode_identity::FunctionHeader> callees{
        {"FadePalette", 0x9b546},
    };
    const auto classified = pseudocode_identity::classify_listing(
        wrapper, requested, callees);
    CHECK(classified.kind == pseudocode_identity::ListingKind::requested);
    CHECK(classified.header.name == "FadeInScreen");
    CHECK(classified.header.start_ea == 0x9b63e);
}

TEST_CASE("F5 on a wrapper that produces the callee listing is classified as callee") {
    const auto callee = listing({
        "//----- (000000000009B546) ----------------------------------------------------",
        "void __fastcall FadePalette(int a1, int a2)",
        "{",
        "  return;",
        "}",
    });

    const pseudocode_identity::FunctionHeader requested{"FadeInScreen", 0x9b63e};
    const std::vector<pseudocode_identity::FunctionHeader> callees{
        {"FadePalette", 0x9b546},
    };
    const auto classified = pseudocode_identity::classify_listing(
        callee, requested, callees);
    CHECK(classified.kind == pseudocode_identity::ListingKind::callee);
    CHECK(classified.header.name == "FadePalette");
    CHECK(classified.header.start_ea == 0x9b546);
    CHECK_FALSE(pseudocode_identity::listing_displays_function(
        callee, "FadeInScreen", 0x9b63e));
}

TEST_CASE("an unrelated listing is neither requested nor callee") {
    const auto other = listing({
        "//----- (00000000000734B0) ----------------------------------------------------",
        "void LoadLevel()",
        "{",
        "}",
    });
    const auto classified = pseudocode_identity::classify_listing(
        other,
        {"FadeInScreen", 0x9b63e},
        {{"FadePalette", 0x9b546}});
    CHECK(classified.kind == pseudocode_identity::ListingKind::none);
}

TEST_CASE("Hex-Rays renamed unique-callee wrapper is classified as wrapper") {
    const auto aliased = listing({
        "void FadeOutScreenFrom0To4()",
        "{",
        "  FadePalette(0, 4);",
        "}",
    });

    CHECK(pseudocode_identity::simple_wrapper_callee_name(aliased)
        == "FadePalette");

    const auto classified = pseudocode_identity::classify_listing(
        aliased,
        {"FadeInScreen", 0x9b63e},
        {{"FadePalette", 0x9b546}});
    CHECK(classified.kind == pseudocode_identity::ListingKind::wrapper);
    CHECK(classified.header.name == "FadeOutScreenFrom0To4");
    CHECK(classified.header.start_ea == BADADDR);
    CHECK_FALSE(pseudocode_identity::listing_displays_function(
        aliased, "FadeInScreen", 0x9b63e));
}

TEST_CASE("return of the unique callee is still a wrapper") {
    const auto returned = listing({
        "int FadeOutScreenFrom0To4()",
        "{",
        "  return FadePalette(0, 4);",
        "}",
    });
    CHECK(pseudocode_identity::simple_wrapper_callee_name(returned)
        == "FadePalette");
    CHECK(pseudocode_identity::classify_listing(
        returned,
        {"FadeInScreen", 0x9b63e},
        {{"FadePalette", 0x9b546}}).kind
        == pseudocode_identity::ListingKind::wrapper);
}

TEST_CASE("a larger body that calls the callee is not a wrapper") {
    const auto larger = listing({
        "void FadeScreenOut()",
        "{",
        "  FadePalette(0, 4);",
        "  WaitForVBlank();",
        "}",
    });
    CHECK(pseudocode_identity::simple_wrapper_callee_name(larger).empty());
    CHECK(pseudocode_identity::classify_listing(
        larger,
        {"FadeInScreen", 0x9b63e},
        {{"FadePalette", 0x9b546}}).kind
        == pseudocode_identity::ListingKind::none);
}

TEST_CASE("wrapper heuristic requires a unique callee") {
    const auto aliased = listing({
        "void FadeOutScreenFrom0To4()",
        "{",
        "  FadePalette(0, 4);",
        "}",
    });
    CHECK(pseudocode_identity::classify_listing(
        aliased,
        {"FadeInScreen", 0x9b63e},
        {{"FadePalette", 0x9b546}, {"WaitForVBlank", 0x1000}}).kind
        == pseudocode_identity::ListingKind::none);
}

TEST_CASE("generation errors include distinct codes, titles, and listing lines") {
    const auto preview = pseudocode_identity::first_listing_lines(
        listing({
            "//----- (000000000009B546) ----------------------------------------------------",
            "void __fastcall FadePalette(int a1, int a2)",
            "{",
            "  return;",
            "}",
        }),
        2);
    REQUIRE(preview.size() == 2);

    const std::string mismatch = pseudocode_identity::format_generation_error(
        pseudocode_identity::kCodeIdentityMismatch,
        {"FadeInScreen", 0x9b63e},
        "IDA View-A",
        {"Pseudocode-A"},
        preview,
        "listing displays callee FadePalette (0x9b546) rather than the requested function");
    CHECK(mismatch.find(pseudocode_identity::kCodeIdentityMismatch) != std::string::npos);
    CHECK(mismatch.find("FadeInScreen") != std::string::npos);
    CHECK(mismatch.find("0x9b63e") != std::string::npos);
    CHECK(mismatch.find("FadePalette") != std::string::npos);
    CHECK(mismatch.find("Pseudocode-A") != std::string::npos);
    CHECK(mismatch.find("IDA View-A") != std::string::npos);
    CHECK(mismatch.find("void __fastcall FadePalette") != std::string::npos);

    const std::string rejected = pseudocode_identity::format_generation_error(
        pseudocode_identity::kCodeActionRejected,
        {"LoadLevel", 0x734b0},
        "Pseudocode-A",
        {"Pseudocode-A"},
        {});
    CHECK(rejected.find(pseudocode_identity::kCodeActionRejected) != std::string::npos);
    CHECK(rejected.find("hx:GenPseudo") != std::string::npos);
    CHECK(rejected.find(pseudocode_identity::kCodeIdentityMismatch) == std::string::npos);

    const std::string not_target = pseudocode_identity::format_generation_error(
        pseudocode_identity::kCodeNotTargetPseudocode,
        {"StartNewGame", 0x8b37a},
        "IDA View-A",
        {"Pseudocode-A"},
        {});
    CHECK(not_target.find(pseudocode_identity::kCodeNotTargetPseudocode) != std::string::npos);
    CHECK(not_target.find("StartNewGame") != std::string::npos);
    CHECK(not_target.find(pseudocode_identity::kCodeNotDisassembly) == std::string::npos);
}

} // TEST_SUITE
