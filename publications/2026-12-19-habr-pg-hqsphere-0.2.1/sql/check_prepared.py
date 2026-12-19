import subprocess as sp,os,json
from pathlib import Path as P
root=P(__file__).resolve().parents[1]
script=(root/'sql/04_prepare.sql').read_text()
parts=['SET plan_cache_mode=force_generic_plan;',script]
for k in range(65):
 parts.append(f"EXECUTE hq_radius(1234567890123456789,{k});")
 parts.append(f"SELECT id,hq_hamming(hash,1234567890123456789) FROM media_hashes WHERE bit_count((hash # 1234567890123456789::bigint)::bit(64))<={k} ORDER BY 2,id;")
 parts.append("SELECT 'PAIR_END';")
s=sp.check_output(['psql','-XqAt','-v','ON_ERROR_STOP=1','-c','\n'.join(parts)],text=True)
for k,part in enumerate(s.split('PAIR_END')[:-1]):
 lines=part.strip().splitlines();assert len(lines)%2==0
 n=len(lines)//2;assert lines[:n]==lines[n:],k
print('65 ordered prepared result sets match independent bit_count')
