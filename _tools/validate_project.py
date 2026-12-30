import re, sys

s = open('KRWEngine.xcodeproj/project.pbxproj', encoding='utf-8').read()
c = re.sub(r'/\*.*?\*/', '', s, flags=re.S)
print('brace', c.count('{'), c.count('}'), 'paren', c.count('('), c.count(')'))
ids = set(re.findall(r'\b([A-Z][0-9A-F]{23})\b', c))
defined = set(re.findall(r'^\t\t([A-Z][0-9A-F]{23})\b', c, flags=re.M))
print('ids', len(ids), 'defined', len(defined), 'undef', sorted(ids - defined))
print('sources', len(re.findall(r'in Sources \*/ = \{isa = PBXBuildFile', s)),
      'resources', len(re.findall(r'in Resources \*/ = \{isa = PBXBuildFile', s)),
      'frameworks', len(re.findall(r'framework in Frameworks \*/ = \{isa = PBXBuildFile', s)))
print('hwx refs', len(re.findall(r'\.hwx', s)))
for f in ['CyanideMinimalApp.swift', 'cyanide_minimal_bridge.m',
          'cyanide_minimal_log.m', 'RemoteCall.m', 'duo_milestone.m',
          'terminus_backend.m', 'kutils.m', 'UIKit.framework',
          'mcp_server.m', 'mcp_eval_js.m', 'mcp_eval_prelude.js',
          'mcp_server.h', 'mcp_eval_js.h',
          'krw_hud_http_server.m', 'krw_hud_http_server.h']:
    if ('%s"' % f) not in s:
        print('MISSING', f)
for f in ['cyanide_compat.m', 'ContentView.swift', 'EngineModel.swift']:
    if ('%s"' % f) in s:
        print('UNEXPECTED', f)
print('old names:', re.findall(r'Knives\w*|hud_(?!http_server)\w+|cyanide_compat', s))
