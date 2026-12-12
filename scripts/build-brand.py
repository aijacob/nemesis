# Regenerates assets/brand/*.svg and src/report/brand.js.
# Needs Python 3 with fontTools and the Inter Display font (OFL): pip install fonttools
# Font path can be overridden with INTER_DIR.
from fontTools.ttLib import TTFont
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.pens.boundsPen import BoundsPen
import os, sys
ROOT=os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
OUT=os.path.join(ROOT,'assets','brand')
f=TTFont(os.path.join(os.environ.get('INTER_DIR','/usr/share/fonts/opentype/inter'),'InterDisplay-ExtraBold.otf'))
gs=f.getGlyphSet(); cmap=f.getBestCmap(); upm=f['head'].unitsPerEm
CAP=f['OS/2'].sCapHeight
fm=TTFont(os.path.join(os.environ.get('INTER_DIR','/usr/share/fonts/opentype/inter'),'InterDisplay-Medium.otf')); gsm=fm.getGlyphSet(); cmapm=fm.getBestCmap()
def text_path(txt,x,base,size,fill,opacity=1,track=0):
    scale=size/fm['head'].unitsPerEm; out=[]
    for ch in txt:
        gname=cmapm.get(ord(ch))
        if not gname: continue
        g=gsm[gname]; pen=SVGPathPen(gsm); g.draw(TransformPen(pen,(scale,0,0,-scale,x,base)))
        c=pen.getCommands()
        if c: out.append(c)
        x+=g.width*scale+track
    return f'<path d="{" ".join(out)}" fill="{fill}" opacity="{opacity}"/>', x
THEMES={'light':dict(ink='#16181d',red='#c42b1f',bg='#f6f5f1',tile='#16181d',tileink='#eceae4',tilered='#ef5a4c'),
        'dark':dict(ink='#eceae4',red='#ef5a4c',bg='#0f1013',tile='#16181d',tileink='#eceae4',tilered='#ef5a4c')}

def glyph(ch,x,scale,base):
    g=gs[cmap[ord(ch)]]; pen=SVGPathPen(gs)
    g.draw(TransformPen(pen,(scale,0,0,-scale,x,base)))
    return pen.getCommands(), g.width*scale

def bracket_path(o,L,t,size):
    # filled L shapes (crisper than strokes), 4 corners
    e=size-o; p=[]
    p.append(f'M{o} {o}h{L}v{t}h{-(L-t)}v{L-t}h{-t}z')
    p.append(f'M{e} {o}v{L}h{-t}v{-(L-t)}h{-(L-t)}v{-t}z')
    p.append(f'M{e} {e}h{-L}v{-t}h{L-t}v{-(L-t)}h{t}z')
    p.append(f'M{o} {e}v{-L}h{t}v{L-t}h{L-t}v{t}z')
    return ''.join(p)

def mark(ink,red):
    return f'<path d="{bracket_path(4,16,6,64)}" fill="{ink}"/><rect x="24" y="24" width="16" height="16" fill="{red}"/>'

def icon(t):
    return (f'<rect width="64" height="64" rx="14" fill="{t["tile"]}"/>'
            f'<path d="{bracket_path(11,13,4.5,64)}" fill="{t["tileink"]}"/><rect x="25" y="25" width="14" height="14" fill="{t["tilered"]}"/>')

def wordmark(ink,red,x0,base,cap_h,track=0.06,dots=True):
    scale=cap_h/CAP; x=x0; parts=[]; dot=cap_h*0.2
    letters='NEMESIS'
    for i,ch in enumerate(letters):
        d,w=glyph(ch,x,scale,base); parts.append(f'<path d="{d}" fill="{ink}"/>')
        bp=BoundsPen(gs); gs[cmap[ord(ch)]].draw(bp); xmax=bp.bounds[2]*scale
        x+=w
        if dots:
            dx=x-(w-xmax)+cap_h*0.1
            parts.append(f'<rect x="{dx:.2f}" y="{base-dot:.2f}" width="{dot:.2f}" height="{dot:.2f}" fill="{red}"/>')
            x=dx+dot+cap_h*0.19
        else:
            x+=cap_h*track
    return ''.join(parts), x

def write(name,w,h,body,title='NEMESIS'):
    s=f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w:.0f} {h:.0f}" width="{w:.0f}" height="{h:.0f}" role="img" aria-label="{title}"><title>{title}</title>{body}</svg>\n'
    open(os.path.join(OUT,name),'w').write(s); return s

for tn,t in THEMES.items():
    sfx='' if tn=='light' else '-dark'
    write(f'mark{sfx}.svg',64,64,mark(t['ink'],t['red']),'NEMESIS mark')
    # horizontal lockup: mark 64 high, wordmark cap 26
    wm,end=wordmark(t['ink'],t['red'],86,45,26)
    write(f'logo{sfx}.svg',end+4,64,mark(t['ink'],t['red'])+wm)
    # lockup with descriptor line
    wm2,end2=wordmark(t['ink'],t['red'],86,38,24)
    desc,dend=text_path('Neural Evaluation, Monitoring & Exploitation Security Intelligence System',87,58,10.5,t['ink'],.62,.2)
    write(f'logo-full{sfx}.svg',max(end2,dend)+4,64,mark(t['ink'],t['red'])+wm2+desc)
write('icon.svg',64,64,icon(THEMES['light']),'NEMESIS icon')
write('favicon.svg',64,64,icon(THEMES['light']),'NEMESIS')
# GitHub social preview 1280x640
t=THEMES['dark']
wm,end=wordmark(t['ink'],t['red'],0,0,72)
scale=4
soc=(f'<rect width="1280" height="640" fill="#0f1013"/>'
     f'<g transform="translate(120 160) scale({scale})">{mark(t["ink"],t["red"])}</g>'
     f'<g transform="translate(120 520)">{wm}</g>'
     + text_path('Find it. Prove it. Fix it. Open-source AI security agent, zero telemetry.',122,580,26,'#b4b6bd')[0])
write('social-preview.svg',1280,640,soc,'NEMESIS')
print('ok', sorted(os.listdir(OUT)))

# ---- inline brand module for the console and HTML report (theme-aware) ----
wm,end=wordmark('currentColor','RED',86,45,26)
wm=wm.replace('fill="RED"','class="r"')
inline_logo=f'<svg class="nm-logo" viewBox="0 0 {end+4:.0f} 64" role="img" aria-label="N.E.M.E.S.I.S."><path d="{bracket_path(4,16,6,64)}" fill="currentColor"/><rect class="r" x="24" y="24" width="16" height="16"/>{wm}</svg>'
fav=open(os.path.join(OUT,'favicon.svg')).read().strip()
import urllib.parse
js=("// Generated from assets/brand by the logo build. Inline so the console and reports need no external files.\n"
    f"export const LOGO_SVG = {inline_logo!r};\n"
    f"export const FAVICON_DATA_URI = 'data:image/svg+xml,' + {urllib.parse.quote(fav)!r};\n")
open(os.path.join(ROOT,'src','report','brand.js'),'w').write(js)
print('brand.js', len(js))
