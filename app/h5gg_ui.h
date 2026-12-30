#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Builds the loopback path+query for an overlay page ("index", "hud",
/// "menu", "script", "selftest", "icon"), e.g. "/ui/index.html?lang=ja" or
/// "/ui/menu?name=mod.html". Does not include scheme/host/port. For "menu" and
/// "script", `name` must be a safe file name that exists in Documents/scripts,
/// Documents/www, Documents or the bundled default_scripts directory.
FOUNDATION_EXPORT NSString * _Nullable KREH5GGUIOverlayPath(
    NSString *page, NSString * _Nullable name, BOOL light,
    double autoHideSeconds, NSString * _Nullable language,
    NSDictionary<NSString *, NSString *> * _Nullable extraQuery,
    NSString * _Nullable * _Nullable error);

/// YES when `name` is a safe .html/.htm/.js script name that can be read from
/// Documents/scripts, Documents/www, Documents or the bundled default_scripts
/// directory.
FOUNDATION_EXPORT BOOL KREH5GGUIScriptExists(NSString * _Nullable name);

/// Documents/scripts (created on demand by KREH5GGUIPutScript).
FOUNDATION_EXPORT NSString *KREH5GGUIScriptsDirectory(void);
/// Bundled default_scripts directory (app bundle, may be nil in host tests).
FOUNDATION_EXPORT NSString * _Nullable KREH5GGUIDefaultScriptsDirectory(void);

/// Catalog rows shared by GET /ui/scripts, MCP h5gg_script_list and
/// h5gg.getLocalScripts. Each row: name, source ("documents"|"default"),
/// default (BOOL), kind ("html"|"js"), size, url_path ("/ui/menu?name=..." for
/// HTML or "/ui/script?name=..." for JS; relative to http://127.0.0.1:<port>).
FOUNDATION_EXPORT NSArray<NSDictionary<NSString *, id> *> *KREH5GGUIListScripts(void);

/// Full GET /ui/scripts JSON object: ok, base_url, port, scripts (with absolute
/// "url"), default_scripts (names), local_scripts (names), counts.
FOUNDATION_EXPORT NSDictionary<NSString *, id> *KREH5GGUIScriptCatalog(
    unsigned short port);

/// Writes `content` (max 8 MiB) to Documents/scripts/<name> (atomic) and
/// returns {name, path, bytes, kind, source, url_path}. `name` must be a safe
/// file name ending in .html, .htm or .js.
FOUNDATION_EXPORT NSDictionary<NSString *, id> * _Nullable KREH5GGUIPutScript(
    NSString *name, NSString *content,
    NSString * _Nullable * _Nullable error);

/// Serves a GET under /ui/* (path without query). Returns the body and sets
/// contentType/statusCode; returns nil on 404/405 with *error set.
FOUNDATION_EXPORT NSData * _Nullable KREH5GGUIHandleGET(
    NSString *path, NSString *query, unsigned short port,
    NSString * _Nullable * _Nullable contentType, int * _Nullable statusCode,
    NSString * _Nullable * _Nullable error);

/// Shim JS read from the bundled h5gg_shim.js resource (or a minimal fallback
/// when the resource is missing).
FOUNDATION_EXPORT NSString *KREH5GGUIShimScript(void);

/// Transparent HUD HTML (light/heavy) served at /ui/hud.html. `bare` hides the
/// small HUD box/canvas decoration (blank transparent HUD window for ESP use).
FOUNDATION_EXPORT NSString *KREH5GGUIHUDHTML(BOOL light, double autoHideSeconds,
                                             unsigned short port, BOOL bare);

NS_ASSUME_NONNULL_END
