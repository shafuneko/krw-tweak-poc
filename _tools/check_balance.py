import io
import re
import sys

def strip_code(s):
    s = re.sub(r'/\*.*?\*/', '', s, flags=re.S)
    s = re.sub(r'//[^\n]*', '', s)
    s = re.sub(r'"(?:\\.|[^"\\])*"', '""', s)
    s = re.sub(r"'(?:\\.|[^'\\])*'", "''", s)
    return s

for path in sys.argv[1:]:
    src = io.open(path, encoding='utf-8').read()
    t = strip_code(src)
    pairs = [('{', '}'), ('(', ')'), ('[', ']')]
    ok = all(t.count(a) == t.count(b) for a, b in pairs)
    print(path, 'braces', t.count('{'), t.count('}'), 'parens', t.count('('), t.count(')'),
          'brackets', t.count('['), t.count(']'), 'OK' if ok else 'MISMATCH')
