import re
# Only prose nodes. Keep fenced code, inline code, math, HTML, URLs and links literal.
units='MiB|GiB|KiB|MB|GB|KB|МиБ|КиБ|ГиБ|мкс|мс|ГБ|байт(?:а|ов)?|bits?|bytes?|words?|°'
short='в|во|на|с|со|у|по|из|до|за|при|про|об|от|без|для|под|о|к|ко|и|или|а|но|не|the|an|a|of|to|in|or|on|at|for|and|by|as|if|with'
def prose(s):
    s=re.sub(r'(?<![\w.])('+short+r') (?=[\w«“])',r'\1'+'\u00a0',s,flags=re.I)
    s=re.sub(r'(\d) ('+units+r')\b',r'\1'+'\u00a0'+r'\2',s)
    s=re.sub('(?<=\\w) — ', '\u00a0— ',s)
    # Prevent long unbreakable runs.
    return re.sub(r'(?:[\w.]+\u00a0){3,}',lambda m:' '.join('\u00a0'.join(m[0].split('\u00a0')[i:i+2]) for i in range(0,len(m[0].split('\u00a0')),2)),s)
def md(s):
    return ''.join(x if i%2 else prose(x) for i,x in enumerate(re.split(r'(\x60{3}.*?\x60{3}|\x60[^\x60\n]*\x60|\$[^\n$]*\$|<[^>\n]*>|https?://[^\s)]+|\]\([^)]+\))',s,flags=re.S)))
