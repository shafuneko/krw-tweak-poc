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
for f in ['engine_bridge.m', 'engine_log.m', 'engine_mem.m', 'engine_process.m',
          'engine_script.m', 'EngineModel.swift', 'KRWEngineApp.swift',
          'ContentView.swift', 'JavaScriptCore.framework']:
    if ('path = "%s"' % f) not in s:
        print('MISSING', f)
print('old names:', re.findall(r'Knives\w*|hud_\w+', s))
