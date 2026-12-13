"""Render polished, illustrative project previews and a 15-second tour GIF."""
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'docs' / 'previews'
OUT.mkdir(parents=True, exist_ok=True)
W,H=1280,760
P={'paper':'#f3f1eb','white':'#fbfaf6','ink':'#192a42','muted':'#77808a','line':'#d9d7ce','blue':'#244c9a','wash':'#e4ebf7','coral':'#c95d49','redwash':'#f7e6e0','gold':'#bb8d3c','green':'#518167','greenwash':'#e1ede5'}
try:
    sans=ImageFont.truetype('/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf',15)
    small=ImageFont.truetype('/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf',11)
    tiny=ImageFont.truetype('/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf',9)
    serif=ImageFont.truetype('/usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf',39)
    serif_i=ImageFont.truetype('/usr/share/fonts/truetype/dejavu/DejaVuSerif-Italic.ttf',39)
    title=ImageFont.truetype('/usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf',25)
except OSError:
    sans=small=tiny=serif=serif_i=title=ImageFont.load_default()
def base():
    im=Image.new('RGB',(W,H),P['paper']);d=ImageDraw.Draw(im)
    d.rectangle((0,0,W,61),fill=P['white']);d.line((0,61,W,61),fill=P['line'])
    d.ellipse((29,20,51,42),outline=P['coral'],width=2);d.text((32,23),'SA',font=tiny,fill=P['coral'])
    d.text((61,20),'shadow',font=sans,fill=P['ink']);d.text((119,20),'audit',font=sans,fill=P['muted'])
    d.text((893,25),'●  SERVIÇO CONECTADO     POLÍTICA  1.0.0',font=tiny,fill=P['muted'])
    d.rectangle((0,62,193,H-43),fill='#efede6');d.line((192,62,192,H-43),fill=P['line'])
    d.text((28,94),'CADERNO  01—04',font=tiny,fill=P['muted']);d.rectangle((19,119,177,158),fill='#e1dfd8');d.rectangle((19,119,21,158),fill=P['blue']);d.text((34,133),'01  Revisão',font=small,fill=P['ink']);d.text((34,177),'02  Histórico',font=small,fill=P['muted'])
    d.rectangle((20,490,173,699),fill='#e8e5dc');d.text((32,509),'SA / FIELD NOTE',font=tiny,fill=P['blue']);note=ImageFont.truetype('/usr/share/fonts/truetype/dejavu/DejaVuSerif-Italic.ttf',17);d.text((32,550),'Cada',font=note,fill=P['ink']);d.text((32,574),'comando',font=note,fill=P['ink']);d.text((32,598),'pede revisão',font=note,fill=P['ink']);d.text((32,622),'antes da',font=note,fill=P['ink']);d.text((32,646),'passagem.',font=note,fill=P['ink']);d.line((32,675,63,675),fill=P['gold'])
    d.line((220,H-43,W,H-43),fill=P['line']);d.text((220,H-30),'SHADOWAUDIT / 1.0',font=tiny,fill='#a0a09a');d.text((751,H-30),'LEITURA DE TEXTO · NENHUMA EXECUÇÃO',font=tiny,fill='#a0a09a')
    return im,d
def header(d):
    d.text((225,91),'FOLHA DE INSPEÇÃO     SA—261213',font=tiny,fill=P['blue']);d.text((225,119),'Antes de',font=serif,fill=P['ink']);d.text((225,158),'deixar passar.',font=serif_i,fill=P['blue']);d.text((225,211),'Cole a proposta do agente. A gente lê o comando, aponta o que encontrou',font=small,fill=P['muted']);d.text((225,230),'e registra o que não consegue provar.',font=small,fill=P['muted'])
def command(d,cmd):
    d.rectangle((224,264,1239,449),fill=P['white'],outline=P['line']);d.text((247,281),'01',font=tiny,fill=P['coral']);d.text((273,278),'Comando sob revisão',font=sans,fill=P['ink']);d.text((1184,282),f'{len(cmd):02d} / 600',font=tiny,fill=P['muted']);d.text((248,326),cmd,font=small,fill=P['ink']);d.line((247,357,1216,357),fill=P['line']);d.text((248,376),'WORKSPACE DECLARADO',font=tiny,fill=P['muted']);d.text((248,399),'/workspace/app  (opcional)',font=tiny,fill='#a3a39c');d.rectangle((1060,376,1216,422),fill=P['blue']);d.text((1080,393),'INSPECIONAR   ↗',font=tiny,fill='white')
def result(d,kind='review'):
    y=477;fill={'review':'#f4ebd7','block':P['redwash'],'allow':P['greenwash']}[kind];color={'review':P['gold'],'block':P['coral'],'allow':P['green']}[kind];label={'review':'REVISÃO HUMANA','block':'BLOQUEADO','allow':'READ ONLY'}[kind]
    d.rectangle((224,y,1035,680),fill=fill,outline=P['line']);d.text((247,y+18),f'VEREEDITO / {label}',font=tiny,fill=P['muted']);d.text((247,y+48),label,font=title,fill=P['ink']);d.text((247,y+90),'Ação identificada. Inspecione o escopo e o plano antes de decidir.',font=small,fill=P['muted']);d.rectangle((896,y+19,1014,y+50),outline=color,width=1);d.text((910,y+29),'DECISÃO REGISTRADA',font=tiny,fill=color)
    d.rectangle((1048,y,1239,583),fill=P['white'],outline=P['line']);d.text((1065,y+17),'SINAL DE RISCO',font=tiny,fill=P['muted']);d.text((1065,y+44),'74 / 100',font=title,fill=P['ink']);d.rectangle((1065,y+88,1220,y+94),fill='#e8e3d8');d.rectangle((1065,y+88,1180,y+94),fill=color)
def frame(cmd,kind,stage):
    im,d=base();header(d);command(d,cmd)
    if stage>=1:result(d,kind)
    if stage>=2:
        d.rectangle((224,614,1239,680),fill=P['blue']);d.text((247,629),'REVISOR',font=tiny,fill='#cdd7e6');d.text((247,649),'Papai',font=small,fill='white');d.text((424,629),'SHA-256 DO PLANO',font=tiny,fill='#cdd7e6');d.text((424,649),'91a4…e28c',font=small,fill='white');d.text((730,629),'CONFIRMAÇÃO',font=tiny,fill='#cdd7e6');d.text((730,649),'RELEASE A31B7C2F',font=small,fill='white');d.rectangle((1059,628,1215,667),outline='#cad6e6');d.text((1073,641),'EMITIR RECIBO ↗',font=tiny,fill='white')
    if stage>=3:
        d.rectangle((770,220,1217,359),fill=P['greenwash'],outline='#ccddd2');d.text((791,237),'RECIBO ASSINADO · USO ÚNICO',font=tiny,fill=P['green']);d.text((791,263),'90 segundos · comando vinculado ao hash',font=small,fill=P['ink']);d.text((791,300),'eyJ2IjoxLCJhdWRpdF9pZCI6ImEzMWI3YzJm…',font=tiny,fill=P['muted']);d.text((791,329),'ShadowAudit não executa o comando.',font=tiny,fill=P['green'])
    return im
# Overview screenshot depicts a human-reviewed force push; these previews are authored mockups, not live page captures.
imgs=[frame('git push --force origin main','review',0),frame('git push --force origin main','review',1),frame('git push --force origin main','review',2),frame('git push --force origin main','review',3),frame('rm -rf $HOME','block',1),frame('git status --short','allow',1)]
imgs[1].quantize(colors=128,method=2).save(OUT/'shadowaudit-overview-v2.png',optimize=True)
imgs[2].quantize(colors=128,method=2).save(OUT/'shadowaudit-review-v2.png',optimize=True)
imgs[4].quantize(colors=128,method=2).save(OUT/'shadowaudit-block-v2.png',optimize=True)
tour=[im.resize((960,570),Image.Resampling.LANCZOS).quantize(colors=96,method=2) for im in imgs]
tour[0].save(OUT/'shadowaudit-tour-v2.gif',save_all=True,append_images=tour[1:],duration=[2500]*6,loop=0,optimize=True,disposal=2)
print('Created 3 corrected preview PNG files and a 15-second GIF.')
