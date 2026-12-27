from pathlib import Path
import base64
p=Path(__file__).resolve().parent
def read(name):return (p/name).read_text(encoding="utf-8")
s=read('app.html').replace('@styles',read('style.css')).replace('ICONS_JSON',read('icons.json')).replace('@app',read('practice.js')+'\n'+read('gmail.js')+'\n'+read('app.js'))
for file in ['hills.webp','400.woff2','600.woff2']:
    s=s.replace('@'+file,base64.b64encode((p/file).read_bytes()).decode())
(p.parent/'app/src/main/assets/index.html').write_text(s.replace('@preview',''),encoding="utf-8")
(p.parent/'CyberSathi-Preview.html').write_text(s.replace('@preview',read('preview.js')),encoding="utf-8")
