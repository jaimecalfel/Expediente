# Aplica la 16.55 (boton Antibioticos) sobre el index 16.54. Uso: python aplicar_16_55.py <index 16.54> <salida>
import sys,os,hashlib
A='e883b488a39a10f6a7f4774237e8eed3eaf123d7e74b6bfcc2d18afb8b0b9f19'
B='57a6552a7a5a9372b03fc703c669993ad25915e617387a267590e52cdd29ef2d'
raw=open(sys.argv[1],'rb').read()
assert hashlib.sha256(raw).hexdigest()==A,'El index de entrada no es la 16.54 publicada'
s=raw.decode('utf-8')
def r(a,b):
    global s
    assert s.count(a)==1,(s.count(a),a[:60]); s=s.replace(a,b)
r('''<span>Agregar Últimos Laboratorios</span></button>`:""}''','''<span>Agregar Últimos Laboratorios</span></button>`:""}${/^cl(?:2)?-medicamentos$/.test(id)?`<button type="button" class="cl-lastlabs abx-b" title="Antibióticos que ha tenido el paciente según sus indicaciones, con días y fechas">${(typeof window.__gmIco==="function"&&window.__gmIco())||""}<span>Antibióticos</span></button>`:""}''')
r('content="16.54"','content="16.55"')
r('Versión 16.54 · Fecha de publicación: 30.12.26','Versión 16.55 · Fecha de publicación: 30.12.26')
b=open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'abx.html'),'rb').read().decode('utf-8').replace('\r\n','\n')
i=s.rindex('</body>'); o=(s[:i]+b+s[i:]).encode('utf-8')
assert hashlib.sha256(o).hexdigest()==B,'El resultado no coincide con el archivo probado'
open(sys.argv[2],'wb').write(o); print('OK',B)
