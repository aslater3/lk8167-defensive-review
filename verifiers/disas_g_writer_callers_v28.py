
import hashlib, json, struct, bisect
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

LK='../rea-analysis/lidar2022-lk-payload.bin'
LK_SHA='6d71f9b522bf2954f3a57137c9f5e0a8fad081dd3e618ee36b280d820cb13e01'
DUMP='<cache>/scratch/v28-g-writer-callers-disas.txt'
ANAL='<cache>/scratch/v28-g-writer-callers-analysis.json'
SUMM='<cache>/scratch/v28-g-writer-callers-summary.json'
NL=chr(10)
blob=Path(LK).read_bytes()
assert hashlib.sha256(blob).hexdigest()==LK_SHA,'LK hash mismatch'
BASE=0x41E00000
FILE_END=BASE+len(blob)
G=0x41E3B170
DL=0x44FFF000
DL_END=0x45000000
R=0x41E51580
FILL_END=0x41E67178
FIRST_FIT_START=0x41E50FE8
STACK_LO=0x41E5F1EC
STACK_HI=0x41E671EC
MAT=0x41E18E28
STORE=0x41E18E2A

def off(a):
    return a-BASE

def rd32(a):
    if a is None or a<BASE or a+4>FILE_END:
        return None
    return struct.unpack('<I',blob[off(a):off(a)+4])[0]

def classify(v):
    if v is None:
        return 'unknown'
    if DL<=v<DL_END:
        return 'download_range_ATTACKER_CONTROLLED'
    if R<=v<FILL_END:
        return 'fill_range_ATTACKER_INFLUENCED_POSTFILL'
    if BASE<=v<FILE_END:
        return 'lk_image_static'
    if FILE_END<=v<0x41E4706C:
        return 'lk_bss_static'
    if STACK_LO<=v<STACK_HI:
        return 'stack'
    if v>=FIRST_FIT_START:
        return 'heap'
    return 'other'

md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
md.skipdata=True
all_rows=[{'addr':i.address,'m':i.mnemonic,'op':i.op_str,'bytes':i.bytes.hex(),'size':i.size} for i in md.disasm(blob,BASE)]
addrs=[r['addr'] for r in all_rows]
addr_idx={r['addr']:k for k,r in enumerate(all_rows)}

def window(lo,hi):
    i=bisect.bisect_left(addrs,lo)
    rows=[]
    while i<len(all_rows) and all_rows[i]['addr']<hi:
        rows.append(all_rows[i])
        i+=1
    return rows

def ins_str(r):
    return '0x%08x %s %s'%(r['addr'],r['m'],r['op'])

def fmt(rows):
    return ['0x%08x  %-8s %-40s %s'%(r['addr'],r['m'],r['op'],r['bytes']) for r in rows]

def mem_base_imm(op):
    i=op.find('[')
    if i==-1:
        return None,None
    j=op.find(']',i)
    if j==-1:
        return None,None
    parts=[p.strip() for p in op[i+1:j].split(',')]
    base=parts[0] if parts else None
    imm=0
    if len(parts)>1:
        p=parts[1]
        if p.startswith('#'):
            try:
                imm=int(p[1:],0)
            except Exception:
                imm=None
        else:
            imm='reg:'+p
    return base,imm

def imm_of(op):
    parts=[p.strip() for p in op.split(',')]
    last=parts[-1]
    if last.startswith('#'):
        try:
            return int(last[1:],0)
        except Exception:
            return None
    return None

WRITE_MNS=('mov','movs','movw','movt','add','adds','sub','subs','bic','bics','orr','orrs','eor','eors','lsl','lsls','lsr','lsrs','asr','asrs','mvn','mvns','and','ands','mul','muls','uxtb','uxth','sxtb','sxth','rev','rev16','clz','rbit','neg','negs')

def reg_ok(reg):
    return bool(reg) and (reg.startswith('r') or reg in ('ip','lr','sp'))

def is_write_to(p,reg):
    m=p['m']
    op=p['op']
    first=op.split(',')[0].strip() if op else ''
    if m.startswith('ldr') and first==reg:
        return True
    if m in WRITE_MNS and first==reg:
        return True
    if (m=='pop' or m.startswith('ldm')) and reg in op:
        return True
    return False

def trace_value(rows,idx,reg,depth=0):
    if depth>6 or not reg_ok(reg) or reg=='pc':
        return {'class':'unknown','why':'depth/reg limit'}
    for j in range(idx-1,max(-1,idx-200),-1):
        p=rows[j]
        m=p['m']
        op=p['op']
        if m in ('bl','blx'):
            if reg in ('r0','r1','r2','r3'):
                return {'class':'unknown','why':'call-clobber at '+ins_str(p)}
            continue
        if not is_write_to(p,reg):
            continue
        parts=[x.strip() for x in op.split(',')]
        if m in ('mov','movs'):
            src=parts[1] if len(parts)>1 else '?'
            if src.startswith('#'):
                v=imm_of(op)
                return {'class':classify(v),'value':(hex(v) if v is not None else None),'def':ins_str(p),'why':'mov imm'}
            if src=='pc':
                v=p['addr']+4
                return {'class':classify(v),'value':hex(v),'def':ins_str(p),'why':'mov pc'}
            return trace_value(rows,j,src,depth+1)
        if m in ('movw','movt'):
            v=imm_of(op)
            if m=='movt':
                for k in range(j-1,max(-1,j-5),-1):
                    q=rows[k]
                    if q['m']=='movw' and q['op'].split(',')[0].strip()==reg:
                        vw=imm_of(q['op'])
                        if vw is not None and v is not None:
                            v=((v&0xFFFF)<<16)|(vw&0xFFFF)
                        break
                    if is_write_to(q,reg):
                        break
                return {'class':classify(v),'value':(hex(v) if v is not None else None),'def':ins_str(p),'why':'movt+movw'}
            return {'class':'constant_partial','value':(hex(v) if v is not None else None),'def':ins_str(p),'why':'movw'}
        if m in ('add','adds','sub','subs'):
            sign=1 if m.startswith('add') else -1
            operands=parts[1:]
            if len(operands)==1 and operands[0]=='pc':
                t=trace_value(rows,j,reg,depth+1)
                tv=t.get('value')
                pcv=p['addr']+4
                if isinstance(tv,str) and tv.startswith('0x'):
                    try:
                        v=int(tv,16)+sign*pcv
                        return {'class':classify(v),'value':hex(v),'def':ins_str(p),'why':'reg+=pc on traced prior','base_trace':t}
                    except Exception:
                        pass
                return {'class':'unknown','def':ins_str(p),'why':'reg+=pc untraced prior','base_trace':t}
            base_reg=None
            imm=0
            okp=True
            for s2 in operands:
                if s2=='pc':
                    base_reg='pc'
                elif s2.startswith('#'):
                    try:
                        imm+=int(s2[1:],0)
                    except Exception:
                        okp=False
                elif reg_ok(s2):
                    base_reg=s2
                else:
                    okp=False
            if not okp:
                return {'class':'unknown','def':ins_str(p),'why':'arith unparsed'}
            if base_reg=='pc':
                v=(p['addr']+4)+sign*imm
                return {'class':classify(v),'value':hex(v),'def':ins_str(p),'why':'pc-rel arith'}
            if base_reg:
                t=trace_value(rows,j,base_reg,depth+1)
                tv=t.get('value')
                if isinstance(tv,str) and tv.startswith('0x'):
                    try:
                        v=int(tv,16)+sign*imm
                        return {'class':classify(v),'value':hex(v),'def':ins_str(p),'why':'arith on traced base','base_trace':t}
                    except Exception:
                        pass
                return {'class':'unknown','def':ins_str(p),'why':'arith untraced base '+str(base_reg),'base_trace':t}
            return {'class':'unknown','def':ins_str(p),'why':'arith no base'}
        if m.startswith('ldr'):
            base,imm2=mem_base_imm(op)
            if base=='pc' and isinstance(imm2,int):
                la=((p['addr']+4)&~3)+imm2
                v=rd32(la)
                return {'class':classify(v),'value':(hex(v) if v is not None else None),'def':ins_str(p),'why':'literal','literal_addr':hex(la)}
            if base=='sp' and isinstance(imm2,int):
                return {'class':'stack_load','def':ins_str(p),'why':'ldr via sp','imm':imm2}
            if reg_ok(base):
                t=trace_value(rows,j,base,depth+1)
                return {'class':'memory_load','def':ins_str(p),'why':'ldr via '+str(base),'imm':str(imm2),'base_trace':t}
            return {'class':'unknown','def':ins_str(p),'why':'ldr unhandled base '+str(base)}
        if m=='pop' or m.startswith('ldm'):
            return {'class':'stack_load','def':ins_str(p),'why':'multi-reg load'}
        return {'class':'unknown','def':ins_str(p),'why':'unhandled mnemonic '+m}
    return {'class':'unknown','why':'no defining write within 200 ins'}

PINS=[
 (0x41E18E84,'push','{r4, lr}'),
 (0x41E18E86,'ldr','r4, [pc, #0x24]'),
 (0x41E18E88,'add','r4, pc'),
 (0x41E18E8A,'ldr','r3, [r4]'),
 (0x41E18E92,'ldr','r1, [r3, #0xc]'),
 (0x41E18E98,'blx','r1'),
 (0x41E18EAA,'pop','{r4, pc}'),
 (0x41E13BFC,'push','{r0, r1, r2, r4, r5, r6, r7, lr}'),
 (0x41E13BFE,'mov','r4, r0'),
 (0x41E13C06,'bl','#0x41e18e84'),
 (0x41E13C14,'ldr','r4, [r0, #0x14]'),
 (0x41E13C16,'blx','r4'),
 (0x41E18E28,'add','ip, pc'),
 (0x41E18E2A,'str.w','r4, [ip]'),
]
pin_rows=[]
pins_ok=0
for a,m,op in PINS:
    k=addr_idx.get(a)
    got=None
    good=False
    if k is not None:
        r=all_rows[k]
        got=r['m']+' '+r['op']
        good=(r['m']==m) and (r['op'].replace(' ','').lower()==op.replace(' ','').lower())
    pin_rows.append({'addr':hex(a),'expect':m+' '+op,'got':got,'ok':good})
    if good:
        pins_ok+=1
lit1=rd32(0x41E18EAC)
lit2=rd32(0x41E18EB0)
lit_ok=(lit1==0x222E4) and (lit2==0x222C8)
if pins_ok!=len(PINS) or not lit_ok:
    print('PIN_FAIL_DO_NOT_CLAIM pins_ok=%d of %d lit_ok=%s'%(pins_ok,len(PINS),lit_ok))
    print(json.dumps(pin_rows))
    raise SystemExit(1)

func_start=None
for a in range(MAT,max(BASE,MAT-0x400),-2):
    k=addr_idx.get(a)
    if k is None:
        continue
    r=all_rows[k]
    if r['m']=='push' and 'lr' in r['op']:
        func_start=a
        break
if func_start is None:
    func_start=MAT-0x200
func_end=None
for a in range(func_start,min(FILE_END,func_start+0x400),2):
    k=addr_idx.get(a)
    if k is None:
        continue
    r=all_rows[k]
    if r['m']=='pop' and 'pc' in r['op']:
        func_end=a+r['size']
        break
if func_end is None:
    func_end=func_start+0x400
func_rows=window(func_start,func_end)

store_idx=next((i for i,r in enumerate(func_rows) if r['addr']==STORE),None)
if store_idx is None:
    print('STORE SITE NOT IN FUNCTION WINDOW')
    raise SystemExit(1)
r4_trace=trace_value(func_rows,store_idx,'r4')

def collect_stack_loads(tr,out):
    if not isinstance(tr,dict):
        return
    if tr.get('class')=='stack_load' and isinstance(tr.get('imm'),int):
        out.append(tr)
    bt=tr.get('base_trace')
    if isinstance(bt,dict):
        collect_stack_loads(bt,out)

stack_loads=[]
collect_stack_loads(r4_trace,stack_loads)
spill_traces=[]
seen_slots=set()
for sl in stack_loads:
    imm=sl.get('imm')
    if imm in seen_slots:
        continue
    seen_slots.add(imm)
    la=int(sl['def'].split()[0],16)
    li=next((i for i,r in enumerate(func_rows) if r['addr']==la),None)
    if li is None:
        continue
    found=None
    for j in range(li-1,-1,-1):
        p=func_rows[j]
        if not p['m'].startswith('str'):
            continue
        b,im=mem_base_imm(p['op'])
        if b=='sp' and im==imm:
            src=p['op'].split(',')[0].strip()
            found={'store_ins':ins_str(p),'src':src,'src_trace':trace_value(func_rows,j,src)}
            break
    spill_traces.append({'slot':hex(imm),'load_ins':sl['def'],'spill':found})

callers=[]
for r in all_rows:
    if r['m'] in ('bl','blx'):
        op=r['op'].strip()
        if op.startswith('#'):
            try:
                t=int(op[1:],0)
            except Exception:
                continue
            if (t&~1)==func_start:
                callers.append(r['addr'])
caller_info=[]
for c in callers:
    lo=max(BASE,c-0x120)
    hi=min(FILE_END,c+0x20)
    rows=window(lo,hi)
    ci=next((i for i,r in enumerate(rows) if r['addr']==c),None)
    if ci is None:
        continue
    args={}
    for regname in ('r0','r1','r2','r3'):
        args[regname]=trace_value(rows,ci,regname)
    caller_info.append({'call_ins':ins_str(rows[ci]),'call_addr':hex(c),'window':[hex(lo),hex(hi)],'args':args,'window_rows':[ins_str(r) for r in rows]})

gadj=[]
for i,r in enumerate(func_rows):
    if not r['m'].startswith('str'):
        continue
    b,im=mem_base_imm(r['op'])
    if not reg_ok(b):
        continue
    bt=trace_value(func_rows,i,b)
    bv=bt.get('value')
    if isinstance(bv,str) and bv.startswith('0x'):
        try:
            v=int(bv,16)
        except Exception:
            continue
        if abs(v-G)<=0x40:
            src=r['op'].split(',')[0].strip()
            gadj.append({'str_ins':ins_str(r),'base_value':bv,'delta':hex(v-G),'src':src,'src_trace':trace_value(func_rows,i,src)})

def flat_classes(tr,out):
    if not isinstance(tr,dict):
        return
    out.append(str(tr.get('class')))
    bt=tr.get('base_trace')
    if isinstance(bt,dict):
        flat_classes(bt,out)

classes=[]
flat_classes(r4_trace,classes)
for sp in spill_traces:
    if sp.get('spill'):
        flat_classes(sp['spill'].get('src_trace'),classes)
for ci in caller_info:
    for regname,tr in (ci.get('args') or {}).items():
        flat_classes(tr,classes)

if any('ATTACKER' in c for c in classes):
    verdict='G_WRITER_VALUE_ATTACKER_INFLUENCED_CANDIDATE'
elif any(c in ('unknown','memory_load','stack_load','constant_partial') for c in classes):
    verdict='G_WRITER_VALUE_PROVENANCE_PARTIALLY_UNRESOLVED'
else:
    verdict='G_WRITER_VALUE_STATIC_BOUNDED_NEGATIVE'

def compact(tr,d=0):
    if not isinstance(tr,dict) or d>4:
        return None
    out={'class':tr.get('class'),'value':tr.get('value'),'def':tr.get('def'),'why':str(tr.get('why'))[:120]}
    bt=tr.get('base_trace')
    if isinstance(bt,dict):
        c=compact(bt,d+1)
        if c:
            out['base']=c
    return out

summary={
 'pins_ok':pins_ok,
 'pins_total':len(PINS),
 'func_start':hex(func_start),
 'func_end':hex(func_end),
 'r4_trace':compact(r4_trace),
 'spill_traces':[{'slot':s['slot'],'load_ins':s['load_ins'],'spill':({'store_ins':s['spill']['store_ins'],'src':s['spill']['src'],'src_trace':compact(s['spill']['src_trace'])} if s.get('spill') else None)} for s in spill_traces],
 'callers':[{'call_ins':c['call_ins'],'args':{k:compact(v) for k,v in c['args'].items()}} for c in caller_info],
 'gadj':[{'str_ins':g['str_ins'],'delta':g['delta'],'src':g['src'],'src_trace':compact(g['src_trace'])} for g in gadj],
 'classes':classes,
 'verdict':verdict,
}

lines=[]
lines.append('=== PINS ===')
lines.append(json.dumps(pin_rows,indent=2))
lines.append('literal@0x41e18eac=%s literal@0x41e18eb0=%s'%(str(hex(lit1) if lit1 is not None else None),str(hex(lit2) if lit2 is not None else None)))
lines.append('')
lines.append('=== WRITER FUNCTION %s..%s VERBATIM [O] ==='%(hex(func_start),hex(func_end)))
lines.extend(fmt(func_rows))
lines.append('')
lines.append('=== R4 TRACE AT STORE %s (deep heuristic [I]) ==='%hex(STORE))
lines.append(json.dumps(r4_trace,indent=2))
lines.append('')
lines.append('=== STACK SPILL RESOLUTIONS [I] ===')
lines.append(json.dumps(spill_traces,indent=2))
lines.append('')
for ci in caller_info:
    lines.append('=== CALLER %s window %s..%s VERBATIM [O] ==='%(ci['call_ins'],ci['window'][0],ci['window'][1]))
    lines.extend(ci['window_rows'])
    lines.append('ARGS='+json.dumps(ci['args'],indent=2))
    lines.append('')
lines.append('=== G-ADJACENT STORES IN FUNCTION [O ins, I traces] ===')
lines.append(json.dumps(gadj,indent=2))
Path(DUMP).write_text(NL.join(lines)+NL)
Path(ANAL).write_text(json.dumps({'lk_sha256_pinned':LK_SHA,'func_start':hex(func_start),'func_end':hex(func_end),'pin_rows':pin_rows,'r4_trace':r4_trace,'spill_traces':spill_traces,'caller_info':caller_info,'gadj':gadj,'classes':classes,'verdict':verdict,'labels':'[O] verbatim sweep listings and pins are ground truth modulo linear-sweep/skipdata limits [I]; value traces are heuristic backward dataflow [I]; runtime reachability/ordering of the writer relative to the sink call is NOT established statically [I]; hardware value of *(G) UNKNOWN [I].'},indent=2))
Path(SUMM).write_text(json.dumps(summary))

print('PINS_OK=%d OF %d'%(pins_ok,len(PINS)))
print('FUNC=%s..%s rows=%d'%(hex(func_start),hex(func_end),len(func_rows)))
print('R4_TRACE_CLASS=%s'%str((r4_trace or {}).get('class')))
print('CALLERS_N=%d GADJ_N=%d SPILLS_N=%d'%(len(caller_info),len(gadj),len(spill_traces)))
print('CLASSES='+json.dumps(classes))
print('VERDICT='+verdict)
print('DISAS_V28_DONE')
