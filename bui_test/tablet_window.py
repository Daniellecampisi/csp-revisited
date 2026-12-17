"""Inspect/close only a caller-identified campaign-created Chrome task via native UI."""
import argparse,json,re,time,uuid
from pathlib import Path
import xml.etree.ElementTree as ET
import tablet_night as t

def inspect(root,task,close=False):
    out=root/('window_task_'+str(task)+'_'+uuid.uuid4().hex[:8]);out.mkdir()
    raw=t.adb('shell','dumpsys','window','windows');(out/'windows_before.txt').write_text(raw,encoding='utf-8')
    sections=re.split(r'(?=  Window #\d+ Window\{)',raw)
    matches=[s for s in sections if re.search(r'com\.android\.chrome/[^\n]* t'+str(task)+r'\}',s)]
    if len(matches)!=1:raise RuntimeError('One exact Chrome window for requested task is required')
    if 'mViewVisibility=0x0' not in matches[0]:raise RuntimeError('Requested campaign window is not visible; refused stale-frame interaction')
    frame=re.search(r'Frames:.*?frame=\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]',matches[0]);assert frame
    x1,y1,x2,y2=map(int,frame.groups())
    b=t.session()
    try:
        # Focus the verified campaign window's blank central content area so
        # Android exposes its toolbar rather than only the other split pane.
        t.adb('shell','input','tap',str((x1+x2)//2),str((y1+y2)//2));time.sleep(.4)
        xml=b.snap(out,'before');nodes=list(ET.fromstring(xml).iter())
        empty=[n for n in nodes if 'find your tabs here' in n.get('text','').lower()]
        if close and len(empty)==1:
            values=list(map(int,re.findall(r'\d+',empty[0].get('bounds',''))))
            if len(values)==4 and x1<=(values[0]+values[2])//2<x2:
                t.adb('shell','input','keyevent','4');time.sleep(1)
                record=dict(task=task,frame=[x1,y1,x2,y2],close_requested=True,close_selected=True,
                    method='Android Back from verified empty campaign window tab overview',empty_control=empty[0].attrib)
                (out/'activities_after.txt').write_text(t.adb('shell','dumpsys','activity','activities'),encoding='utf-8')
                (out/'windows_after.txt').write_text(t.adb('shell','dumpsys','window','windows'),encoding='utf-8')
                b.snap(out,'after');t.dump(out/'result.json',record);print(json.dumps(record),flush=True);return
        menus=[]
        for n in nodes:
            if n.get('resource-id')!='com.android.chrome:id/menu_button':continue
            values=list(map(int,re.findall(r'\d+',n.get('bounds',''))))
            if len(values)==4 and x1<=(values[0]+values[2])//2<x2 and y1<=(values[1]+values[3])//2<y2:menus.append((n,values))
        if len(menus)!=1:raise RuntimeError('No unique menu inside the verified campaign task frame')
        n,values=menus[0];t.adb('shell','input','tap',str((values[0]+values[2])//2),str((values[1]+values[3])//2));time.sleep(.7)
        xml=b.snap(out,'menu');nodes=list(ET.fromstring(xml).iter());labels=[n.get('text') for n in nodes if n.get('text')]
        record=dict(task=task,frame=[x1,y1,x2,y2],menu_node=n.attrib,menu_labels=labels,close_requested=close)
        print(json.dumps(record),flush=True)
        choices=[n for n in nodes if n.get('text')=='Close window']
        if close and len(choices)==1:
            values=list(map(int,re.findall(r'\d+',choices[0].get('bounds',''))))
            if not x1<=(values[0]+values[2])//2<x2:raise RuntimeError('Close window control lies outside verified task')
            t.adb('shell','input','tap',str((values[0]+values[2])//2),str((values[1]+values[3])//2));time.sleep(1)
            record['close_selected']=True
        else:t.adb('shell','input','keyevent','4');record['close_selected']=False
        (out/'activities_after.txt').write_text(t.adb('shell','dumpsys','activity','activities'),encoding='utf-8')
        b.snap(out,'after');t.dump(out/'result.json',record)
    finally:b.close()

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--root',type=Path,required=True);ap.add_argument('--task',type=int,required=True);ap.add_argument('--close',action='store_true');args=ap.parse_args();t.verify();inspect(args.root.resolve(),args.task,args.close)
