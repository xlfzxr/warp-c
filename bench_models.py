import http.client, json, time, sys, statistics

HOST='127.0.0.1'
PORTS={'go':8080,'c':8090}
KEY='local-test-key'
MODEL=sys.argv[1] if len(sys.argv)>1 else 'nemotron-3.5-lightning-free'
TRIALS=int(sys.argv[2]) if len(sys.argv)>2 else 5
PROMPT='Reply with exactly the word OK and nothing else.'

def req(port, stream):
    c=http.client.HTTPConnection(HOST, port, timeout=120)
    body=json.dumps({'model':MODEL,'messages':[{'role':'user','content':PROMPT}],'max_tokens':32,'temperature':0,'stream':stream})
    hdr={'Content-Type':'application/json','Authorization':'Bearer '+KEY}
    t0=time.monotonic()
    try:
        c.request('POST','/v1/chat/completions',body,hdr)
        r=c.getresponse()
        if not stream:
            data=r.read()
            dt=time.monotonic()-t0
            if r.status!=200: return ('err',r.status,dt,data[:200].decode('utf-8','replace'))
            j=json.loads(data)
            txt=j['choices'][0]['message'].get('content') or ''
            return ('ok',j.get('usage',{}).get('completion_tokens'),dt,txt.strip())
        else:
            ttft=None; first_any=None; text=''; chunks=0
            buf=b''
            while True:
                chunk=r.read(4096)
                if not chunk: break
                if first_any is None: first_any=time.monotonic()-t0
                buf+=chunk
                while b'\n' in buf:
                    line,buf=buf.split(b'\n',1)
                    line=line.strip()
                    if not line.startswith(b'data:'): continue
                    payload=line[5:].strip()
                    if payload==b'[DONE]': continue
                    try: ev=json.loads(payload)
                    except Exception: continue
                    ch=ev.get('choices') or [{}]; d=(ch[0].get('delta') or {})
                    cont=d.get('content') or ''
                    if cont and ttft is None: ttft=time.monotonic()-t0
                    text+=cont; chunks+=1
            dt=time.monotonic()-t0
            if r.status!=200: return ('err',r.status,dt,buf[:200])
            return ('ok',ttft if ttft is not None else first_any,dt,text.strip())
    except Exception as e:
        return ('exc',type(e).__name__,time.monotonic()-t0,str(e))
    finally:
        c.close()

res={k:{'stream':[], 'nonstream':[]} for k in PORTS}
for i in range(TRIALS):
    for mode in ('nonstream','stream'):
        for name,port in PORTS.items():
            out=req(port, mode=='stream')
            res[name][mode].append(out)
            print(f"trial {i+1:02d} {mode:9s} {name:2s}: {out}", flush=True)

print('\n=== SUMMARY', MODEL, '===')
for mode in ('nonstream','stream'):
    for name in PORTS:
        oks=[x for x in res[name][mode] if x[0]=='ok']
        if not oks: print(name,mode,'NO OK'); continue
        if mode=='nonstream':
            times=[x[2] for x in oks]
            print(f"{name:2s} {mode:9s}: total avg={statistics.mean(times):.3f}s med={statistics.median(times):.3f}s min={min(times):.3f} max={max(times):.3f} n={len(oks)}")
        else:
            tt=[x[1] for x in oks]; tot=[x[2] for x in oks]
            print(f"{name:2s} {mode:9s}: ttft avg={statistics.mean(tt):.3f}s med={statistics.median(tt):.3f}s | total avg={statistics.mean(tot):.3f}s med={statistics.median(tot):.3f}s n={len(oks)}")
