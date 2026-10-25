"""Offline campaign tests with synthetic UART/TCP, never a physical board or meter."""
import contextlib
import io
from pathlib import Path
import tempfile
import threading
import hashlib
import json
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import campaign_protocol as cp
from campaign_run import summarize, run_campaign
from runtime_control import RuntimeControl
from session_control import SessionControl
from uart_frames import Decoder, encode, HELLO, TIME, ACK, DATA
from uart_tcp_bridge import run_port


class StopSimulation(Exception):
    pass


class CampaignTests(unittest.TestCase):
    def parameters(self, cid='11'*8, warmups=1, handshakes=1):
        return dict(campaign_id=cid, choice=1, warmups=warmups, handshakes=handshakes,
                    timeout_ms=1000, marker=True)

    def test_bounds_crc_and_one_shot_association(self):
        for identity in ('', '11 '*8, 'g'*16, '../'+'1'*13):
            with self.subTest(identity=identity), self.assertRaises(ValueError):
                cp.request('00'*8,**self.parameters(identity))
        for key, value in [('warmups',-1),('warmups',33),('handshakes',0),
                           ('handshakes',128),('timeout_ms',999),('marker',2)]:
            args=self.parameters();args[key]=value
            with self.subTest(key=key,value=value), self.assertRaises(ValueError):
                cp.request('00'*8,**args)
        wire=cp.request('00'*8,**self.parameters())
        decoder=Decoder();decoded=[]
        for byte in encode(cp.START,wire):
            decoded += decoder.feed(bytes([byte]))
        self.assertEqual(decoded,[(cp.START,wire)])
        with tempfile.TemporaryDirectory() as temp:
            control=RuntimeControl(Path(temp)/'control.json')
            control.issue_campaign('a','00'*8,self.parameters(),time.monotonic()+5)
            self.assertIsNone(control.take_campaign_command('01'*8))
            self.assertIsNotNone(control.take_campaign_command('00'*8))
            self.assertIsNone(control.take_campaign_command('00'*8))
            control.issue_campaign_go('b',self.parameters(),1,time.monotonic()+5)
            self.assertIsNone(control.take_campaign_command('00'*8,'22'*8,1))
            self.assertIsNone(control.take_campaign_command('00'*8,'11'*8,0))
            self.assertIsNotNone(control.take_campaign_command('00'*8,'11'*8,1))

    def test_statistics_preserve_failure_and_zero_and_exclude_warmups(self):
        rows=[dict(phase='warmup',scenario_passed=True,handshake_success=True,duration_ms=999),
              dict(phase='measured',scenario_passed=True,handshake_success=True,duration_ms=0),
              dict(phase='measured',scenario_passed=True,handshake_success=True,duration_ms=2),
              dict(phase='measured',scenario_passed=False,handshake_success=False,duration_ms=100)]
        result=summarize(rows)
        self.assertEqual(result['duration_mean_ms'],1)
        self.assertEqual(result['successful_duration_samples'],2)
        self.assertEqual(result['measured_handshake_failures'],1)
        self.assertIsNone(summarize(rows[-1:])['duration_mean_ms'])

    def test_bad_summary_and_missing_timing_are_not_success_samples(self):
        with self.assertRaises(ValueError):
            cp.parse_done(cp.SUMMARY.pack(bytes(8),0,2,0,1,1,0,1,0))
        row=cp.parse_result(cp.ROW.pack(bytes(8),0,1,1,0,0,-11004,2,0,0,80000000,0))
        self.assertIsNone(row['duration_ms'])
        self.assertIsNone(row['duration_cycles'])

    def test_orchestrator_keeps_failed_slots_and_separate_campaign_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);elf=root/'firmware.elf';elf.write_bytes(b'synthetic ELF identity')
            firmware_id='sha256:'+hashlib.sha256(elf.read_bytes()).hexdigest()
            calls=[]
            def prepare(scenario,args,directory,index):
                return ['unused'],'owned-test-server',root,directory.name+f'-a{index:04d}',dict(
                    firmware_id=firmware_id,signature='P-256/SHA-256',x509_depth=2,x509_omit_intermediate=None)
            def execute(command,name,attempt_id,index,args,directory,bridge,results,scenario,preparation=None):
                i=index-1;phase='warmup' if i<args.warmups else 'measured'
                success=not (args.current_campaign_id=='33'*8 and i==args.warmups)
                row=dict(campaign_id=args.current_campaign_id,index=i,phase=phase,scenario_choice=1,
                         scenario_passed=success,handshake_success=success,result=0 if success else -11004,
                         ssl_error=0 if success else 2,duration_ms=2 if success else None)
                calls.append(attempt_id)
                bridge.events.append(dict(event='campaign_result',result=row))
                if i+1==args.warmups+args.handshakes:
                    measured=[e['result'] for e in bridge.events if e['result']['phase']=='measured']
                    passed=sum(r['scenario_passed'] for r in measured)
                    done=dict(campaign_id=args.current_campaign_id,status='complete' if passed==args.handshakes else 'complete-with-errors',
                              completed=index,warmups_completed=args.warmups,measured_completed=args.handshakes,
                              measured_scenario_passed=passed,measured_scenario_failed=args.handshakes-passed,
                              measured_handshakes_accepted=passed,error=0)
                    bridge.events.append(dict(event='campaign_done',summary=done))
                return {'outcome':'server_completed'},False
            for cid,warmups,handshakes,expected in [('33'*8,1,2,1),('44'*8,0,1,0)]:
                directory=root/cid;directory.mkdir()
                args=SimpleNamespace(current_campaign_id=cid,runtime_choice=1,warmups=warmups,
                                     handshakes=handshakes,handshake_timeout=1,no_marker=False,elf=elf)
                bridge=SimpleNamespace(events=[],state_lock=threading.Lock(),start=Mock(return_value=True),
                                       stop=Mock(),snapshot=lambda:{'process_alive':True})
                with patch('campaign_run.wait_for_board',return_value='FAKE'), \
                        patch('campaign_run.execute_attempt',side_effect=execute), \
                        contextlib.redirect_stdout(io.StringIO()):
                    status=run_campaign(args,bridge,directory,('X509 valid','x509','P-256','valid'),prepare,None)
                self.assertEqual(status,expected)
                report=json.loads((directory/'campaign.json').read_text())
                self.assertEqual(len(report['results']),warmups+handshakes)
                self.assertEqual(report['unreported_indices'],[])
                self.assertEqual(report['statistics']['successful_duration_samples'],1)
                self.assertEqual(report['statistics']['duration_mean_ms'],2)
                self.assertFalse(args.auto_reset)
                self.assertIsNone(args.runtime_power_capture)
                self.assertTrue((directory/'attempts.csv').is_file())
            self.assertEqual(len(calls),4)  # A failed attempt was never replaced.

    def test_real_bridge_two_campaigns_without_reopening_uart_and_connection_error(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)
            control=RuntimeControl(path/'runtime.json')
            gate=SessionControl(path/'tcp.json')
            campaigns=[self.parameters('11'*8,1,1),self.parameters('22'*8,0,1)]
            current={'campaign':0,'index':0,'attempt':None}
            seen=[];sent=[];transported=[];decoder=Decoder();rx=bytearray()

            def feed(kind,payload):
                rx.extend(encode(kind,payload))

            def ready():
                nonce=bytes([current['campaign']+1])*8
                feed(6,nonce+bytes((1,0x41,0x5f,1)))

            def finish(success):
                c=campaigns[current['campaign']];i=current['index'];phase=int(i>=c['warmups'])
                feed(cp.RESULT,cp.ROW.pack(bytes.fromhex(c['campaign_id']),i,phase,1,int(success),
                     int(success),0 if success else -11004,0 if success else 2,
                     2 if success else 0,160000 if success else 0,80000000,7 if success else 0))
                current['index']+=1
                if current['index']==c['warmups']+c['handshakes']:
                    feed(cp.DONE,cp.SUMMARY.pack(bytes.fromhex(c['campaign_id']),0 if success else 1,
                         current['index'],c['warmups'],c['handshakes'],int(success),int(not success),int(success),0))
                    if current['campaign']==0:
                        current.update(campaign=1,index=0);ready()
                else:
                    feed(cp.NEXT,cp.next_payload(c['campaign_id'],current['index'],c['warmups']))

            class FakeSerial:
                def __enter__(self):return self
                def __exit__(self,*args):pass
                def fileno(self):return -1
                @property
                def in_waiting(self):return len(rx)
                def read(self,count):
                    if not rx:
                        time.sleep(0.001)
                        return b''
                    result=bytes(rx[:count]);del rx[:count];return result
                def write(self,data):
                    for kind,payload in decoder.feed(data):
                        sent.append(kind)
                        c=campaigns[current['campaign']]
                        if kind==cp.START:
                            feed(cp.ACK,payload);feed(cp.NEXT,cp.next_payload(c['campaign_id'],0,c['warmups']))
                        elif kind==cp.GO:
                            feed(cp.GO_ACK,payload);feed(HELLO,bytes([current['index']+5])*8)
                        elif kind==TIME:
                            feed(ACK,payload[:8]+payload[12:]);feed(DATA,payload[12:]+b'synthetic TLS bytes')
                            # Coalesce the final DATA and NEXT/DONE in one UART read.
                            finish(True)
                    return len(data)

            class FakeTCP:
                def setblocking(self,*args):pass
                def getsockname(self):return ('127.0.0.1',1234)
                def getpeername(self):return ('127.0.0.1',4443)
                def send(self,data):transported.append(bytes(data));return len(data)
                def shutdown(self,*args):pass
                def close(self):pass

            def connect(*args,**kwargs):
                if current['campaign']==1:
                    finish(False)
                    raise ConnectionRefusedError('synthetic connection failure')
                return FakeTCP()

            def observe(name,**fields):
                seen.append(dict(event=name,**fields))
                if name=='runtime_ready':
                    c=campaigns[current['campaign']]
                    control.issue_campaign('campaign-start',fields['ready_id'],c,time.monotonic()+10)
                elif name=='campaign_next':
                    c=campaigns[current['campaign']]
                    current['attempt']=c['campaign_id']+str(fields['index'])
                    control.issue_campaign_go(current['attempt'],c,fields['index'],time.monotonic()+10)
                elif name=='boot':
                    gate.issue(current['attempt'],fields['boot_id'],time.monotonic()+10)
                elif name=='campaign_done' and fields['summary']['campaign_id']=='22'*8:
                    raise StopSimulation()

            ready()
            args=SimpleNamespace(port='FAKE',baud=115200,host='127.0.0.1',tcp_port=4443,
                                 session_gate=gate.path,runtime_control=control.path,bootstrap_timeout=1)
            serial=SimpleNamespace(Serial=Mock(return_value=FakeSerial()),EIGHTBITS=8,PARITY_NONE='N',STOPBITS_ONE=1)
            with patch('uart_tcp_bridge.event',side_effect=observe), \
                    patch('uart_tcp_bridge.fcntl.ioctl'), \
                    patch('uart_tcp_bridge.socket.create_connection',side_effect=connect), \
                    patch('uart_tcp_bridge.select.select',side_effect=lambda r,w,e,t:([],w,[])), \
                    contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(StopSimulation):run_port(args,serial,Mock())
            serial.Serial.assert_called_once()
            rows=[e['result'] for e in seen if e['event']=='campaign_result']
            self.assertEqual([r['phase'] for r in rows],['warmup','measured','measured'])
            self.assertEqual([r['handshake_success'] for r in rows],[True,True,False])
            self.assertEqual(sent.count(cp.START),2)
            self.assertEqual(sent.count(cp.GO),3)
            self.assertEqual(transported,[b'synthetic TLS bytes']*2)
            self.assertNotIn(7,sent)  # No legacy SELECT or reset/probe path.
            self.assertNotIn(9,sent)


if __name__=='__main__':unittest.main()
