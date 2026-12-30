#!/usr/bin/env python3
"""Small MCP (JSON-RPC 2.0 over HTTP) smoke-test client for KRW Engine.

Usage:
    python _tools/mcp_client.py http://<iphone-ip>:8765/mcp <token> [--write]

Requires the LAN MCP server to be enabled in the app (Settings -> LAN MCP server).
No third-party Python packages are needed.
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
    required = ["engine_status", "list_processes", "attach", "list_regions",
                "read_memory", "write_memory", "get_value", "set_value",
                "scan_number", "get_results", "clear_results", "eval_js",
                "load_html", "load_js", "save_script", "list_scripts",
                "read_script", "delete_script", "get_ui_html", "get_logs",
                "hud_enable", "hud_disable", "hud_ready", "hud_clear",
                "hud_box", "hud_text", "hud_line", "hud_commit", "hud_status",
                "hud_start_loop", "hud_stop_loop"]
    missing = [name for name in required if name not in tools]
    check("tools/list contains all tools", not missing, f"missing={missing}")

    status, response = rpc(args.url, args.token, 4, "unknown/method")
    check("unknown method -32601",
          isinstance(response, dict) and response.get("error", {}).get("code") == -32601,
          f"response={response}")

    status, _, result = call_tool(args.url, args.token, 5, "engine_status")
    check("engine_status", status == 200 and result is not None and not result[1],
          f"status={status} result={result}")

    status, _, result = call_tool(args.url, args.token, 6, "list_processes")
    check("list_processes", status == 200 and result is not None and not result[1],
          f"status={status} result={result}")

    status, _, result = call_tool(args.url, args.token, 7, "eval_js", {
        "code": "JSON.stringify({pid: pid, regions: h5gg.getRangesList().length, ver: h5gg_internel_version})",
    })
    check("eval_js h5gg bridge", status == 200 and result is not None and not result[1],
          f"status={status} result={result}")

    status, _, result = call_tool(args.url, args.token, 8, "scan_number", {
        "value": "1", "type": "I32", "maxBytes": 262144,
    })
    check("scan_number (bounded)", status == 200 and result is not None,
          f"status={status} result={result}")

    status, _, result = call_tool(args.url, args.token, 9, "get_results", {"count": 5})
    check("get_results", status == 200 and result is not None,
          f"status={status} result={result}")

    status, _, result = call_tool(args.url, args.token, 10, "clear_results")
    check("clear_results", status == 200 and result is not None and not result[1],
          f"status={status} result={result}")

    status, _, result = call_tool(args.url, args.token, 11, "save_script", {
        "name": "krw-smoke.js", "code": "log('smoke', pid);\n'ok'\n",
    })
    check("save_script", status == 200 and result is not None and not result[1],
          f"status={status} result={result}")
    status, _, result = call_tool(args.url, args.token, 12, "read_script",
                                  {"name": "krw-smoke.js"})
    check("read_script", status == 200 and result is not None and "log('smoke'" in result[0],
          f"status={status} result={result}")
    status, _, result = call_tool(args.url, args.token, 13, "delete_script",
                                  {"name": "krw-smoke.js"})
    check("delete_script", status == 200 and result is not None and not result[1],
          f"status={status} result={result}")

    status, _, result = call_tool(args.url, args.token, 14, "get_logs", {"tail": 5})
    check("get_logs", status == 200 and result is not None and not result[1],
          f"status={status} result={result}")

    status, _, result = call_tool(args.url, args.token, 15, "hud_ready")
    check("hud_ready", status == 200 and result is not None and not result[1],
          f"status={status} result={result}")
    status, _, result = call_tool(args.url, args.token, 16, "hud_status")
    check("hud_status", status == 200 and result is not None and not result[1],
          f"status={status} result={result}")

    if args.write:
        status, _, result = call_tool(args.url, args.token, 17, "write_memory", {
            "addr": "0x100000000", "hexdata": "00000000",
        })
        print("write_memory result:", result)

    print("failures:", failures)
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
