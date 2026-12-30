#!/usr/bin/env python3
"""Generate KRWEngine.xcodeproj/project.pbxproj (classic pbxproj, objectVersion 56)."""
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

counter = 0
def new_id(prefix="A"):
    global counter
    counter += 1
    return f"{prefix}{counter:023X}"

file_refs = {}      # key -> id
build_files = {}    # key -> id
sources_phase = []  # list of build file ids
resources_phase = []
frameworks_phase = []

def add_file(key, name, path, ftype, source_tree="<group>"):
    fid = new_id("F")
    file_refs[key] = (fid, name, path, ftype, source_tree)
    return fid

def add_build(key, file_key, phase, comment):
    bid = new_id("B")
    build_files[key] = (bid, file_key, comment)
    phase.append(bid)
    return bid

# ---- Application sources (group "app") ----
app_files = [
    ("cyanide_minimal.h", "cyanide_minimal.h", "sourcecode.c.h"),
    ("cyanide_minimal_log.m", "cyanide_minimal_log.m", "sourcecode.c.objc"),
    ("cyanide_minimal_bridge.m", "cyanide_minimal_bridge.m", "sourcecode.c.objc"),
    ("cyanide_minimal_bridging.h", "cyanide_minimal_bridging.h", "sourcecode.c.h"),
    ("krw_hosted_window.h", "krw_hosted_window.h", "sourcecode.c.h"),
    ("krw_hosted_window.m", "krw_hosted_window.m", "sourcecode.c.objc"),
    ("krw_hosted_diag.h", "krw_hosted_diag.h", "sourcecode.c.h"),
    ("krw_hosted_diag.m", "krw_hosted_diag.m", "sourcecode.c.objc"),
    ("krw_entitlement.h", "krw_entitlement.h", "sourcecode.c.h"),
    ("krw_entitlement.m", "krw_entitlement.m", "sourcecode.c.objc"),
    ("krw_hosting_scan.h", "krw_hosting_scan.h", "sourcecode.c.h"),
    ("krw_hosting_scan.m", "krw_hosting_scan.m", "sourcecode.c.objc"),
    ("krw_hud_http_server.h", "krw_hud_http_server.h", "sourcecode.c.h"),
    ("krw_hud_http_server.m", "krw_hud_http_server.m", "sourcecode.c.objc"),
    ("pm_walk.h", "pm_walk.h", "sourcecode.c.h"),
    ("pm_walk.c", "pm_walk.c", "sourcecode.c.c"),
    ("engine_mem.h", "engine_mem.h", "sourcecode.c.h"),
    ("engine_mem.m", "engine_mem.m", "sourcecode.c.objc"),
    ("engine_process.h", "engine_process.h", "sourcecode.c.h"),
    ("engine_process.m", "engine_process.m", "sourcecode.c.objc"),
    ("engine_bridge.h", "engine_bridge.h", "sourcecode.c.h"),
    ("engine_bridge.m", "engine_bridge.m", "sourcecode.c.objc"),
    ("engine_log.h", "engine_log.h", "sourcecode.c.h"),
    ("engine_log.m", "engine_log.m", "sourcecode.c.objc"),
    ("h5gg_engine.h", "h5gg_engine.h", "sourcecode.c.h"),
    ("h5gg_engine.m", "h5gg_engine.m", "sourcecode.c.objc"),
    ("h5gg_ui.h", "h5gg_ui.h", "sourcecode.c.h"),
    ("h5gg_ui.m", "h5gg_ui.m", "sourcecode.c.objc"),
    ("h5gg_shim.js", "h5gg_shim.js", "sourcecode.javascript"),
    ("h5gg_hud.html", "h5gg_hud.html", "text.html"),
    ("h5gg_hud.js", "h5gg_hud.js", "sourcecode.javascript"),
    ("h5gg_selftest.html", "h5gg_selftest.html", "text.html"),
    ("h5gg_selftest.js", "h5gg_selftest.js", "sourcecode.javascript"),
    ("default_scripts", "default_scripts", "folder"),
    ("mcp_server.h", "mcp_server.h", "sourcecode.c.h"),
    ("mcp_server.m", "mcp_server.m", "sourcecode.c.objc"),
    ("mcp_eval_js.h", "mcp_eval_js.h", "sourcecode.c.h"),
    ("mcp_eval_js.m", "mcp_eval_js.m", "sourcecode.c.objc"),
    ("mcp_eval_prelude.js", "mcp_eval_prelude.js", "sourcecode.javascript"),
    ("CyanideMinimalApp.swift", "CyanideMinimalApp.swift", "sourcecode.swift"),
    ("info.plist", "info.plist", "text.plist.xml"),
    ("Assets.xcassets", "Assets.xcassets", "folder.assetcatalog"),
]
for key, path, ftype in app_files:
    add_file(("app", key), key, path, ftype)

app_source_keys = [
    "cyanide_minimal_log.m", "cyanide_minimal_bridge.m",
    "krw_hosted_window.m", "krw_hosted_diag.m",
    "krw_entitlement.m", "krw_hosting_scan.m", "krw_hud_http_server.m",
    "pm_walk.c", "engine_mem.m", "engine_process.m", "engine_bridge.m",
    "engine_log.m", "h5gg_engine.m", "h5gg_ui.m",
    "mcp_server.m", "mcp_eval_js.m",
    "CyanideMinimalApp.swift",
]
for key in app_source_keys:
    add_build(("app", key), ("app", key), sources_phase, f"{key} in Sources")

add_build(("app", "Assets.xcassets"), ("app", "Assets.xcassets"),
          resources_phase, "Assets.xcassets in Resources")
add_build(("app", "mcp_eval_prelude.js"), ("app", "mcp_eval_prelude.js"),
          resources_phase, "mcp_eval_prelude.js in Resources")
for res_key in ("h5gg_shim.js", "h5gg_hud.html", "h5gg_hud.js",
                "h5gg_selftest.html", "h5gg_selftest.js",
                "default_scripts"):
    add_build(("app", res_key), ("app", res_key), resources_phase,
              f"{res_key} in Resources")

# ---- vendor/cyanide (full Cyanide beta-7 Terminus/KRW + TaskRop stack) ----
# Minimal M1 build: krw-engine sources are not compiled. Cyanide's own
# kexploit/terminus stack provides kernel_session_start()/krw_init()/offsets/
# kutils/ksafe/target_profile/kaslr, and TaskRop + remote_objc provide the
# RemoteCall path. This mirrors the working Cyanide beta-7 app stack.
vendor_children = []
vendor_root_dir = os.path.join(ROOT, "vendor", "cyanide", "Cyanide")
vendor_sources = []
for sub in ("kexploit", "TaskRop", "tweaks", "terminus/sources/krw",
            "terminus/sources/kaslr",
            "terminus/third_party/libgrabkernel2/src",
            "terminus/third_party/partial/src"):
    base = os.path.join(vendor_root_dir, sub)
    for dirpath, _dirnames, filenames in os.walk(base):
        for name in sorted(filenames):
            if name.endswith((".m", ".c")):
                vendor_sources.append(
                    os.path.relpath(os.path.join(dirpath, name),
                                    vendor_root_dir).replace("\\", "/"))
vendor_sources = sorted(set(vendor_sources))
for path in vendor_sources:
    key = path
    ftype = "sourcecode.c.c" if path.endswith(".c") else "sourcecode.c.objc"
    add_file(("vendor", key), os.path.basename(path), path,
             ftype)
    vendor_children.append(("vendor", key))
    add_build(("vendor", key), ("vendor", key), sources_phase,
              f"{os.path.basename(path)} in Sources")

krw_children = []
kaslr_children = []
tp_children = []
remotecall_files = []

# ---- resources ----
res_dir = os.path.join(ROOT, "resources")
res_children = []
for name in sorted(os.listdir(res_dir)):
    if not name.endswith(".hwx"):
        continue
    add_file(("res", name), name, name, "file")
    res_children.append(("res", name))
    add_build(("res", name), ("res", name), resources_phase,
              f"{name} in Resources")

h5gg_children = []
h5gg_asset_names = [
    "Index-ja.html", "Index-en.html", "Index.html",
    "jquery.min.js", "initial.js",
    "h5gg-js-doc.js", "h5gg-js-doc-en.js", "h5gg-js-doc-ja.js",
    "icon.png", "icon_50.png",
]
for name in h5gg_asset_names:
    if name.endswith(".js"):
        ftype = "sourcecode.javascript"
    elif name.endswith(".png"):
        ftype = "image.png"
    else:
        ftype = "text.html"
    add_file(("h5gg", name), name, name, ftype)
    h5gg_children.append(("h5gg", name))
    add_build(("h5gg", name), ("h5gg", name), resources_phase,
              f"{name} in Resources")

# ---- frameworks ----
add_file(("fw", "UIKit"), "UIKit.framework", "System/Library/Frameworks/UIKit.framework",
         "wrapper.framework", "SDKROOT")
add_file(("fw", "IOKit"), "IOKit.framework", "System/Library/Frameworks/IOKit.framework",
         "wrapper.framework", "SDKROOT")
add_file(("fw", "JavaScriptCore"), "JavaScriptCore.framework",
         "System/Library/Frameworks/JavaScriptCore.framework",
         "wrapper.framework", "SDKROOT")
add_file(("fw", "WebKit"), "WebKit.framework",
         "System/Library/Frameworks/WebKit.framework",
         "wrapper.framework", "SDKROOT")
add_file(("fw", "AVFoundation"), "AVFoundation.framework",
         "System/Library/Frameworks/AVFoundation.framework",
         "wrapper.framework", "SDKROOT")
add_file(("fw", "CoreImage"), "CoreImage.framework",
         "System/Library/Frameworks/CoreImage.framework",
         "wrapper.framework", "SDKROOT")
add_file(("fw", "UniformTypeIdentifiers"), "UniformTypeIdentifiers.framework",
         "System/Library/Frameworks/UniformTypeIdentifiers.framework",
         "wrapper.framework", "SDKROOT")
for fw in ("UIKit", "IOKit", "JavaScriptCore", "WebKit", "AVFoundation",
           "CoreImage", "UniformTypeIdentifiers"):
    add_build(("fw", fw), ("fw", fw), frameworks_phase, f"{fw}.framework in Frameworks")

# ---- product ----
product_id = add_file(("product",), "KRWEngine.app", "KRWEngine.app",
                      "wrapper.application", "BUILT_PRODUCTS_DIR")
product_id = file_refs[("product",)][0]

# ---- groups ----
groups = []
def add_group(name, path, children):
    gid = new_id("G")
    groups.append((gid, name, path, children))
    return gid

g_vendor = add_group("vendor-cyanide", "vendor/cyanide/Cyanide",
                     [("file", file_refs[k][0]) for k in vendor_children])

app_children = []
for key, _, _ in app_files:
    app_children.append(("file", file_refs[("app", key)][0]))
g_app = add_group("app", "app", app_children)
g_res = add_group("resources", "resources",
                  [("file", file_refs[k][0]) for k in res_children])
g_h5gg = add_group("h5gg-ui", "third_party/H5GG",
                   [("file", file_refs[k][0]) for k in h5gg_children])
g_frameworks = add_group("Frameworks", None,
                         [("file", file_refs[("fw", "UIKit")][0]),
                          ("file", file_refs[("fw", "IOKit")][0]),
                          ("file", file_refs[("fw", "JavaScriptCore")][0]),
                          ("file", file_refs[("fw", "WebKit")][0]),
                          ("file", file_refs[("fw", "AVFoundation")][0]),
                          ("file", file_refs[("fw", "CoreImage")][0]),
                          ("file", file_refs[("fw", "UniformTypeIdentifiers")][0])])
g_products = add_group("Products", None, [("file", product_id)])
g_main = add_group(None, None,
                   [("group", g_app), ("group", g_res), ("group", g_vendor),
                    ("group", g_h5gg),
                    ("group", g_frameworks), ("group", g_products)])

# ---- phases / target / project ----
sources_phase_id = new_id("P")
frameworks_phase_id = new_id("P")
resources_phase_id = new_id("P")
target_id = new_id("T")
project_id = new_id("T")
project_cfg_list = new_id("L")
target_cfg_list = new_id("L")
proj_debug = new_id("C")
proj_release = new_id("C")
target_debug = new_id("C")
target_release = new_id("C")

def q(s):
    if isinstance(s, tuple):
        return s[0]
    return s

def format_list(items, indent):
    out = []
    for item in items:
        out.append(f"{indent}{item},")
    return "\n".join(out)

lines = []
lines.append("// !$*UTF8*$!")
lines.append("{")
lines.append("\tarchiveVersion = 1;")
lines.append("\tclasses = {")
lines.append("\t};")
lines.append("\tobjectVersion = 56;")
lines.append("\tobjects = {")
lines.append("")

lines.append("/* Begin PBXBuildFile section */")
for key, (bid, fkey, comment) in build_files.items():
    fid = file_refs[fkey][0]
    lines.append(f"\t\t{bid} /* {comment} */ = {{isa = PBXBuildFile; fileRef = {fid} /* {file_refs[fkey][1]} */; }};")
lines.append("/* End PBXBuildFile section */")
lines.append("")

lines.append("/* Begin PBXFileReference section */")
for key, (fid, name, path, ftype, tree) in file_refs.items():
    extra = ""
    if name and name != path:
        extra = f" name = \"{name}\";"
    elif "/" in path or name.endswith("framework"):
        extra = f" name = \"{name}\";"
    if key == ("product",):
        lines.append(f"\t\t{fid} /* {path} */ = {{isa = PBXFileReference; explicitFileType = {ftype}; includeInIndex = 0; path = \"{path}\"; sourceTree = \"{tree}\"; }};")
    else:
        lines.append(f"\t\t{fid} /* {path} */ = {{isa = PBXFileReference; lastKnownFileType = {ftype};{extra} path = \"{path}\"; sourceTree = \"{tree}\"; }};")
lines.append("/* End PBXFileReference section */")
lines.append("")

lines.append("/* Begin PBXFrameworksBuildPhase section */")
lines.append(f"\t\t{frameworks_phase_id} /* Frameworks */ = {{")
lines.append("\t\t\tisa = PBXFrameworksBuildPhase;")
lines.append("\t\t\tbuildActionMask = 2147483647;")
lines.append("\t\t\tfiles = (")
for bid in frameworks_phase:
    _, fkey, comment = build_files[[k for k, v in build_files.items() if v[0] == bid][0]]
    lines.append(f"\t\t\t\t{bid} /* {comment} */,")
lines.append("\t\t\t);")
lines.append("\t\t\trunOnlyForDeploymentPostprocessing = 0;")
lines.append("\t\t};")
lines.append("/* End PBXFrameworksBuildPhase section */")
lines.append("")

# group lookup for build comments
def comment_for_build(bid):
    for k, v in build_files.items():
        if v[0] == bid:
            return v[2], file_refs[v[1]][1]
    return "", ""

lines.append("/* Begin PBXGroup section */")
for gid, name, path, children in groups:
    lines.append(f"\t\t{gid}" + (f" /* {name} */" if name else "") + " = {")
    lines.append("\t\t\tisa = PBXGroup;")
    lines.append("\t\t\tchildren = (")
    for kind, cid in children:
        cname = None
        if kind == "file":
            for k, v in file_refs.items():
                if v[0] == cid:
                    cname = v[1]
                    break
        else:
            for g2 in groups:
                if g2[0] == cid:
                    cname = g2[1] or "mainGroup"
                    break
        lines.append(f"\t\t\t\t{cid}" + (f" /* {cname} */" if cname else "") + ",")
    lines.append("\t\t\t);")
    if name:
        lines.append(f"\t\t\tname = \"{name}\";")
    if path:
        lines.append(f"\t\t\tpath = \"{path}\";")
    lines.append("\t\t\tsourceTree = \"<group>\";")
    lines.append("\t\t};")
lines.append("/* End PBXGroup section */")
lines.append("")

lines.append("/* Begin PBXNativeTarget section */")
lines.append(f"\t\t{target_id} /* KRWEngine */ = {{")
lines.append("\t\t\tisa = PBXNativeTarget;")
lines.append(f"\t\t\tbuildConfigurationList = {target_cfg_list} /* Build configuration list for PBXNativeTarget \"KRWEngine\" */;")
lines.append("\t\t\tbuildPhases = (")
lines.append(f"\t\t\t\t{sources_phase_id} /* Sources */,")
lines.append(f"\t\t\t\t{frameworks_phase_id} /* Frameworks */,")
lines.append(f"\t\t\t\t{resources_phase_id} /* Resources */,")
lines.append("\t\t\t);")
lines.append("\t\t\tbuildRules = (")
lines.append("\t\t\t);")
lines.append("\t\t\tdependencies = (")
lines.append("\t\t\t);")
lines.append("\t\t\tname = KRWEngine;")
lines.append("\t\t\tproductName = KRWEngine;")
lines.append(f"\t\t\tproductReference = {product_id} /* KRWEngine.app */;")
lines.append("\t\t\tproductType = \"com.apple.product-type.application\";")
lines.append("\t\t};")
lines.append("/* End PBXNativeTarget section */")
lines.append("")

lines.append("/* Begin PBXProject section */")
lines.append(f"\t\t{project_id} /* Project object */ = {{")
lines.append("\t\t\tisa = PBXProject;")
lines.append("\t\t\tattributes = {")
lines.append("\t\t\t\tBuildIndependentTargetsInParallel = 1;")
lines.append("\t\t\t\tLastUpgradeCheck = 1600;")
lines.append("\t\t\t\tTargetAttributes = {")
lines.append(f"\t\t\t\t\t{target_id} = {{")
lines.append("\t\t\t\t\t\tCreatedOnToolsVersion = 16.0;")
lines.append("\t\t\t\t\t};")
lines.append("\t\t\t\t};")
lines.append("\t\t\t};")
lines.append(f"\t\t\tbuildConfigurationList = {project_cfg_list} /* Build configuration list for PBXProject \"KRWEngine\" */;")
lines.append("\t\t\tcompatibilityVersion = \"Xcode 14.0\";")
lines.append("\t\t\tdevelopmentRegion = en;")
lines.append("\t\t\thasScannedForEncodings = 0;")
lines.append("\t\t\tknownRegions = (")
lines.append("\t\t\t\ten,")
lines.append("\t\t\t\tBase,")
lines.append("\t\t\t);")
lines.append(f"\t\t\tmainGroup = {g_main};")
lines.append(f"\t\t\tproductRefGroup = {g_products} /* Products */;")
lines.append("\t\t\tprojectDirPath = \"\";")
lines.append("\t\t\tprojectRoot = \"\";")
lines.append("\t\t\ttargets = (")
lines.append(f"\t\t\t\t{target_id} /* KRWEngine */,")
lines.append("\t\t\t);")
lines.append("\t\t};")
lines.append("/* End PBXProject section */")
lines.append("")

lines.append("/* Begin PBXResourcesBuildPhase section */")
lines.append(f"\t\t{resources_phase_id} /* Resources */ = {{")
lines.append("\t\t\tisa = PBXResourcesBuildPhase;")
lines.append("\t\t\tbuildActionMask = 2147483647;")
lines.append("\t\t\tfiles = (")
for bid in resources_phase:
    comment, name = comment_for_build(bid)
    lines.append(f"\t\t\t\t{bid} /* {comment} */,")
lines.append("\t\t\t);")
lines.append("\t\t\trunOnlyForDeploymentPostprocessing = 0;")
lines.append("\t\t};")
lines.append("/* End PBXResourcesBuildPhase section */")
lines.append("")

lines.append("/* Begin PBXSourcesBuildPhase section */")
lines.append(f"\t\t{sources_phase_id} /* Sources */ = {{")
lines.append("\t\t\tisa = PBXSourcesBuildPhase;")
lines.append("\t\t\tbuildActionMask = 2147483647;")
lines.append("\t\t\tfiles = (")
for bid in sources_phase:
    comment, name = comment_for_build(bid)
    lines.append(f"\t\t\t\t{bid} /* {comment} */,")
lines.append("\t\t\t);")
lines.append("\t\t\trunOnlyForDeploymentPostprocessing = 0;")
lines.append("\t\t};")
lines.append("/* End PBXSourcesBuildPhase section */")
lines.append("")

def config_block(cid, name, settings, comment):
    out = []
    out.append(f"\t\t{cid} /* {comment} */ = {{")
    out.append("\t\t\tisa = XCBuildConfiguration;")
    out.append("\t\t\tbuildSettings = {")
    for key in sorted(settings):
        value = settings[key]
        if isinstance(value, list):
            out.append(f"\t\t\t\t{key} = (")
            for item in value:
                out.append(f"\t\t\t\t\t\"{item}\",")
            out.append("\t\t\t\t);")
        elif isinstance(value, tuple):
            out.append(f"\t\t\t\t{key} = {value[0]};")
        elif value.isdigit():
            out.append(f"\t\t\t\t{key} = {value};")
        else:
            out.append(f"\t\t\t\t{key} = \"{value}\";")
    out.append("\t\t\t};")
    out.append(f"\t\t\tname = {name};")
    out.append("\t\t};")
    return out

proj_debug_settings = {
    "ALWAYS_SEARCH_USER_PATHS": "NO",
    "CLANG_ENABLE_MODULES": "YES",
    "CLANG_ENABLE_OBJC_ARC": "YES",
    "COPY_PHASE_STRIP": "NO",
    "DEBUG_INFORMATION_FORMAT": "dwarf",
    "ENABLE_TESTABILITY": "YES",
    "GCC_C_LANGUAGE_STANDARD": "gnu17",
    "GCC_OPTIMIZATION_LEVEL": "0",
    "IPHONEOS_DEPLOYMENT_TARGET": "17.0",
    "ONLY_ACTIVE_ARCH": "YES",
    "SDKROOT": "iphoneos",
}
proj_release_settings = {
    "ALWAYS_SEARCH_USER_PATHS": "NO",
    "CLANG_ENABLE_MODULES": "YES",
    "CLANG_ENABLE_OBJC_ARC": "YES",
    "COPY_PHASE_STRIP": "YES",
    "DEBUG_INFORMATION_FORMAT": "dwarf-with-dsym",
    "GCC_C_LANGUAGE_STANDARD": "gnu17",
    "IPHONEOS_DEPLOYMENT_TARGET": "17.0",
    "SDKROOT": "iphoneos",
    "VALIDATE_PRODUCT": "YES",
}
common_target_settings = {
    "ARCHS": "arm64e",
    "CODE_SIGN_IDENTITY": "Apple Development",
    "CODE_SIGN_STYLE": "Automatic",
    "CURRENT_PROJECT_VERSION": "1",
    "GENERATE_INFOPLIST_FILE": "NO",
    "HEADER_SEARCH_PATHS": [
        "$(SRCROOT)/app",
        "$(SRCROOT)/vendor/cyanide/Cyanide/kexploit",
        "$(SRCROOT)/vendor/cyanide/Cyanide/TaskRop",
        "$(SRCROOT)/vendor/cyanide/Cyanide/tweaks",
        "$(SRCROOT)/vendor/cyanide/Cyanide/terminus/sources/krw",
        "$(SRCROOT)/vendor/cyanide/Cyanide/terminus/sources/kaslr",
        "$(SRCROOT)/vendor/cyanide/Cyanide/terminus/third_party/libgrabkernel2/include",
        "$(SRCROOT)/vendor/cyanide/Cyanide/terminus/third_party/partial/include",
    ],
    "INFOPLIST_FILE": "app/info.plist",
    "MARKETING_VERSION": "1.0",
    "OTHER_LDFLAGS": ["$(inherited)", "-lcompression", "-lz"],
    "PRODUCT_BUNDLE_IDENTIFIER": "com.shafuneko.krwtweakpoc",
    "PRODUCT_NAME": "KRWEngine",
    "PROVISIONING_PROFILE_SPECIFIER": "",
    "ASSETCATALOG_COMPILER_APPICON_NAME": "AppIcon",
    "SWIFT_OBJC_BRIDGING_HEADER": "app/cyanide_minimal_bridging.h",
    "SWIFT_VERSION": "5.0",
    "SUPPORTED_PLATFORMS": "iphoneos",
    "SUPPORTS_MACCATALYST": "NO",
    "TARGETED_DEVICE_FAMILY": "1,2",
    "WRAPPER_EXTENSION": "app",
}

lines.append("/* Begin XCBuildConfiguration section */")
lines.extend(config_block(proj_debug, "Debug", proj_debug_settings, "Debug"))
lines.extend(config_block(proj_release, "Release", proj_release_settings, "Release"))
lines.extend(config_block(target_debug, "Debug", common_target_settings, "Debug"))
lines.extend(config_block(target_release, "Release", common_target_settings, "Release"))
lines.append("/* End XCBuildConfiguration section */")
lines.append("")

lines.append("/* Begin XCConfigurationList section */")
for cid, debug, release, comment in (
    (project_cfg_list, proj_debug, proj_release, 'Build configuration list for PBXProject "KRWEngine"'),
    (target_cfg_list, target_debug, target_release, 'Build configuration list for PBXNativeTarget "KRWEngine"'),
):
    lines.append(f"\t\t{cid} /* {comment} */ = {{")
    lines.append("\t\t\tisa = XCConfigurationList;")
    lines.append("\t\t\tbuildConfigurations = (")
    lines.append(f"\t\t\t\t{debug} /* Debug */,")
    lines.append(f"\t\t\t\t{release} /* Release */,")
    lines.append("\t\t\t);")
    lines.append("\t\t\tdefaultConfigurationIsVisible = 0;")
    lines.append("\t\t\tdefaultConfigurationName = Release;")
    lines.append("\t\t};")
lines.append("/* End XCConfigurationList section */")
lines.append("\t};")
lines.append(f"\trootObject = {project_id} /* Project object */;")
lines.append("}")
lines.append("")

out_dir = os.path.join(ROOT, "KRWEngine.xcodeproj")
os.makedirs(out_dir, exist_ok=True)
with open(os.path.join(out_dir, "project.pbxproj"), "w", encoding="utf-8", newline="\n") as fh:
    fh.write("\n".join(lines))
print("wrote", os.path.join(out_dir, "project.pbxproj"), len(lines), "lines")
