from pathlib import Path
from html.parser import HTMLParser
import subprocess
base=Path(__file__).resolve().parents[1]
assert (base/'netlify.toml').exists()
assert (base/'public/index.html').exists()
assert (base/'netlify/functions/api.cjs').exists()
html=(base/'public/index.html').read_text(encoding='utf-8')
api=(base/'netlify/functions/api.cjs').read_text(encoding='utf-8')
for item in ['id="authScreen"','id="loginForm"','id="passwordGate"','id="councilorPortal"','id="inicio"','data-set-theme="white"','data-set-theme="blue"','id="accountChangeForm"','id="cpOwnPasswordForm"']:
 assert item in html,item
for item in ['scopedList(user)','requireRole(user,','auth/trocar-senha','oficios','sessoes','token_hash']:
 assert item in api,item
result=subprocess.run(['node','--check',str(base/'netlify/functions/api.cjs')],capture_output=True,text=True)
assert result.returncode==0,result.stderr
print('PASSOU: estrutura, autenticação visual, temas, perfis e sintaxe básica da API.')
