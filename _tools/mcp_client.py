#!/usr/bin/env python3
"""Small MCP (JSON-RPC 2.0 over HTTP) smoke-test client for the Cyanide
minimal PoC app (mcp-eval branch: MCP server + eval_js bridge + logs).

Usage:
    python _tools/mcp_client.py http://<iphone-ip>:8765/mcp <token> [--write]

The endpoint URL and token are shown in the cyan "LAN MCP SERVER" card at the
top of the app and logged to Documents/krw-engine.log ([mcp] server listening
... token=...). No third-party Python packages are needed.
"""
import argparse
import json
import sys
import urllib.error
import urllib.request


def post(url, token, payload, header="Authorization"):
    data = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if header == "Authorization":
        headers["Authorization"] = "Bearer " + token
    else:
        headers["X-API-Key"] = token
    request = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=180) as response:
            body = response.read().decode("utf-8")
            return response.status, (json.loads(body) if body else None)
    except urllib.error.HTTPError as error:
        body = error.read().decode("utf-8", "replace")
        return error.code, body


def rpc(url, token, request_id, method, params=None, header="Authorization"):
    payload = {"jsonrpc": "2.0", "id": request_id, "method": method}
    if params is not None:
        payload["params"] = params
    return post(url, token, payload, header)


def call_tool(url, token, request_id, name, arguments=None):
    status, response = rpc(url, token, request_id, "tools/call",
                           {"name": name, "arguments": arguments or {}})
    if status != 200 or not isinstance(response, dict):
        return status, response, None
    result = response.get("result", {})
    content = result.get("content", [])
    text = content[0].get("text", "") if content else ""
    return status, response, (text, bool(result.get("isError")))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("url")
    parser.add_argument("token")
    parser.add_argument("--write", action="store_true",
                        help="also exercise write tools (requires opt-in in the app)")
    args = parser.parse_args()

    failures = 0

    def check(label, condition, detail=""):
        nonlocal failures
        print(("PASS" if condition else "FAIL"), label, detail if not condition else "")
        if not condition:
            failures += 1

    # 401 without token
    status, body = rpc(args.url, "wrong-token", 1, "ping")
    check("rejects bad token with 401", status == 401, f"status={status} body={body}")

    status, response = rpc(args.url, args.token, 1, "initialize", {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "krw-engine-smoke", "version": "1.0"},
    })
    check("initialize", status == 200 and "result" in response,
          f"status={status} response={response}")
    if status != 200 or "result" not in response:
        sys.exit(1)
    check("initialize serverInfo", "serverInfo" in response["result"])

    status, response = post(args.url, args.token,
                            {"jsonrpc": "2.0", "method": "notifications/initialized"})
    check("notifications/initialized 204", status == 204, f"status={status}")

    status, response = rpc(args.url, args.token, 2, "ping", header="X-API-Key")
    check("ping with X-API-Key", status == 200 and response.get("result") == {},
          f"status={status} response={response}")

    status, response = rpc(args.url, args.token, 3, "tools/list")
    tools = [tool["name"] for tool in response.get("result", {}).get("tools", [])] \
        if isinstance(response, dict) else []
    required = ["engine_status", "get_logs", "run_exploit", "stop_exploit",
                "duo_init_hold", "duo_stop", "duo_status",
                "hosted_window_start", "hosted_window_stop",
                "test_a", "test_b", "test_c", "test_c2",
                "cleanup_old_hud", "hud_http_status", "eval_js",
                "h5gg_bridge_call", "h5gg_script_put", "h5gg_script_list",
                "h5gg_overlay_start", "h5gg_overlay_stop", "h5gg_write_gate",
                "list_processes", "attach", "list_regions", "read_memory",
                "write_memory", "get_value", "set_value", "scan_number",
                "get_results", "clear_results"]
    missing = [name for name in required if name not in tools]
    check("tools/list contains all tools", not missing, f"missing={missing}")

    status, response = rpc(args.url, args.token, 4, "unknown/method")
    check("unknown method -32601",
          isinstance(response, dict) and response.get("error", {}).get("code") == -32601,
          f"response={response}")

    status, _, result = call_tool(args.url, args.token, 5, "engine_status")
    check("engine_status", status == 200 and result is not None and not result[1],
          f"status={status} result={result}")

    status, _, result = call_tool(args.url, args.token, 6, "duo_status")
    check("duo_status", status == 200 and result is not None and not result[1],
          f"status={status} result={result}")

    status, _, result = call_tool(args.url, args.token, 7, "eval_js", {
        "code": "JSON.stringify({hex: hex(255), krwReady: krw.ready(), "
                "appClass: app.class('UIApplication'), "
                "appList: app.classList('UIApplication')})",
    })
    check("eval_js krw/app bridge", status == 200 and result is not None and not result[1],
          f"status={status} result={result}")

    status, _, result = call_tool(args.url, args.token, 8, "eval_js", {
        "code": "try { sb.class('UIApplication'); 'sb-session-active'; } "
                "catch (e) { 'expected-no-duo: ' + e.message; }",
    })
    check("eval_js sb.* session gate", status == 200 and result is not None and not result[1],
          f"status={status} result={result}")

    status, _, result = call_tool(args.url, args.token, 81, "eval_js", {
        "code": "try { app.dlopen('/System/Library/CoreServices/SpringBoard.app/SpringBoard'); 'NOT-BLOCKED'; } "
                "catch (e) { 'blocked: ' + e.message; }",
    })
    check("app.dlopen blocks SpringBoard",
          status == 200 and result is not None and not result[1]
          and "blocked" in result[0],
          f"status={status} result={result}")

    status, _, result = call_tool(args.url, args.token, 9, "get_logs", {"tail": 5})
    check("get_logs", status == 200 and result is not None and not result[1],
          f"status={status} result={result}")

    status, _, result = call_tool(args.url, args.token, 10, "get_logs",
                                  {"tail": 5, "file": "hosted"})
    check("get_logs hosted", status == 200 and result is not None and not result[1],
          f"status={status} result={result}")

    status, _, result = call_tool(args.url, args.token, 11, "hud_http_status")
    check("hud_http_status", status == 200 and result is not None and not result[1],
          f"status={status} result={result}")

    status, _, result = call_tool(args.url, args.token, 12, "h5gg_script_list")
    check("h5gg_script_list", status == 200 and result is not None and not result[1]
          and '"scripts"' in result[0],
          f"status={status} result={result}")

    status, _, result = call_tool(args.url, args.token, 13, "h5gg_bridge_call",
                                  {"cmd": "krw.status"})
    check("h5gg_bridge_call krw.status",
          status == 200 and result is not None and not result[1]
          and "h5ggVersion" in result[0],
          f"status={status} result={result}")

    status, _, result = call_tool(args.url, args.token, 14, "h5gg_bridge_call",
                                  {"cmd": "getProcList", "args": []})
    check("h5gg_bridge_call getProcList returns JSON",
          status == 200 and result is not None,
          f"status={status} result={result}")

    if args.write:
        # Opt-in only: eval_js can perform real kernel / SpringBoard operations.
        status, _, result = call_tool(args.url, args.token, 17, "eval_js", {
            "code": "1 + 1",
        })
        print("eval_js result:", result)

    print("failures:", failures)
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
