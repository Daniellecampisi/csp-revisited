"""Offline adversarial transport checks; no ADB, network or browser activity."""
import json
from pathlib import Path
import socket
import sys
import time
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from firefox50_legacy_collector import RDP
from firefox50_campaign import verdict,attributable_errors

class Log:
 def __init__(self):self.rows=[]
 def write(self,event,**kw):self.rows.append((event,kw))
class Socket:
 def __init__(self,chunks):self.chunks=list(chunks);self.sent=[]
 def settimeout(self,t):pass
 def recv(self,n):
  value=self.chunks.pop(0)
  if isinstance(value,Exception):raise value
  return value
 def sendall(self,b):self.sent.append(b)
def frame(p):
 b=json.dumps(p,ensure_ascii=False).encode();return str(len(b)).encode()+b':'+b
def client(chunks):
 r=RDP(Log());r.sock=Socket(chunks);return r
class LegacyTests(unittest.TestCase):
 def test_partial_multibyte_packet_survives_timeout(self):
  p=dict(from_actor='a',message='policy\u2019s');b=frame(p)
  r=client([b[:15],socket.timeout(),b[15:]])
  with self.assertRaises(socket.timeout):r.receive(time.monotonic()+1)
  self.assertEqual(r.receive(time.monotonic()+1),p)
 def test_typed_response_does_not_consume_notifications(self):
  notices=[{'from':'tab','type':'frameUpdate','frames':[]},{'from':'other','type':'tabAttached'}]
  reply={'from':'tab','type':'tabAttached','threadActor':'never-used'}
  r=client([b''.join(frame(p) for p in notices+[reply])]);seen=[];r.on_packet=seen.append
  self.assertEqual(r.request('tab','attach',lambda p:p.get('type')=='tabAttached'),reply)
  self.assertEqual(seen,notices+[reply]);self.assertEqual(len(r.sock.sent),1)
 def test_navigation_is_not_data_script_execution(self):
  self.assertEqual(verdict('D4',True,True,[],[],[],False,[]),'INCONCLUSIVE')
 def test_collector_arrival_contradicts_block_expectation(self):
  self.assertEqual(verdict('L0',True,True,[],[],[],True,[{}]),'FAIL')
 def test_no_request_is_not_proof_of_block(self):
  self.assertEqual(verdict('L0',True,True,[],[],[],True,[]),'INCONCLUSIVE')
 def test_sibling_csp_message_cannot_pass(self):
  self.assertEqual(attributable_errors([dict(sourceName='sibling',category='CSP')],'child'),[])
if __name__=='__main__':unittest.main()
