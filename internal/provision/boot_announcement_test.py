# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0

import base64,json,os,pathlib,stat,types,unittest
HERE=pathlib.Path(__file__).resolve().parent
SOURCE=HERE/'boot_announcement.py'
class Producer(unittest.TestCase):
 def run_producer(self,mode):
  ns={'__name__':'fixture'};exec(compile(SOURCE.read_text(),str(SOURCE),'exec'),ns)
  ns.update(NONCE='a'*64,PROJECT='fictional-project',ZONE='us-central1-a',NAME='fictional-vm')
  events=[];fds={};nextfd=iter(range(10,30))
  wire=bytes.fromhex('0000000b7373682d6564323535313900000020')+bytes(range(32))
  key='ssh-ed25519 '+base64.b64encode(wire).decode()+' root@example\n'
  def metadata(path):
   values={'project/project-id':ns['PROJECT'],'instance/name':ns['NAME'],'instance/zone':'projects/123/zones/'+ns['ZONE'],'instance/id':'1234567890123456789'}
   if mode=='wrong-instance':values['instance/name']='foreign-vm'
   if mode=='wrong-id':values['instance/id']='01'
   return values[path]
  ns['metadata']=metadata
  def open_file(path,flags,*args):
   fd=next(nextfd);fds[fd]=path;events.append(('open',path,flags));return fd
  def fstat(fd):
   path=fds[fd]
   typ=stat.S_IFCHR if path=='/dev/ttyS3' else stat.S_IFREG
   uid=1000 if mode=='unowned-key' and path.endswith('.pub') else 0
   permissions=0o666 if mode=='writable-key' and path.endswith('.pub') else 0o644
   return types.SimpleNamespace(st_mode=typ|permissions,st_uid=uid,st_size=len(key),st_rdev=os.makedev(4,66 if mode=='wrong-device' else 67))
  def lstat(path):return types.SimpleNamespace(st_mode=stat.S_IFDIR|(0o777 if mode=='writable-parent' else 0o755),st_uid=0)
  def mkdir(path,permissions):
   if mode=='repeat':raise FileExistsError('existing intent')
   events.append(('mkdir',path))
  def write(fd,data):
   events.append(('write',fds[fd],data))
   return len(data)-1 if (mode=='partial-serial' and fds[fd]=='/dev/ttyS3') or (mode=='partial-intent' and fds[fd].endswith('/announcement')) else len(data)
  fake=types.SimpleNamespace(**{name:getattr(os,name) for name in ['O_RDONLY','O_WRONLY','O_NOFOLLOW','O_CREAT','O_EXCL','O_DIRECTORY','O_NONBLOCK','major','minor']})
  fake.geteuid=lambda:1000 if mode=='unprivileged' else 0
  fake.open=open_file;fake.fstat=fstat;fake.lstat=lstat;fake.mkdir=mkdir;fake.write=write
  fake.read=lambda fd,size:key.encode();fake.close=lambda fd:events.append(('close',fds[fd]));fake.fsync=lambda fd:events.append(('fsync',fds[fd]))
  ns['os']=fake
  ns['termios']=types.SimpleNamespace(OPOST=1,TCSANOW=0,tcgetattr=lambda fd:[0,1,0,0,0,0,[]],tcsetattr=lambda fd,when,attrs:events.append(('termios',attrs[1])))
  error=None
  try:ns['main']()
  except (RuntimeError,FileExistsError) as e:error=e
  return events,error
 def test_one_canonical_announcement_after_durable_intent(self):
  events,error=self.run_producer('valid');self.assertIsNone(error)
  writes=[e for e in events if e[0]=='write'];self.assertEqual(len(writes),2)
  self.assertEqual(writes[0][2],writes[1][2]);self.assertEqual(writes[1][1],'/dev/ttyS3')
  serial_index=events.index(writes[1])
  for path in ['/var/lib','/var/lib/ctrldb-login-bootstrap/announcement','/var/lib/ctrldb-login-bootstrap']:
   self.assertLess(events.index(('fsync',path)),serial_index)
  value=json.loads(writes[1][2]);self.assertEqual(value['schema'],'BootstrapHostKeyV1');self.assertEqual(value['nonce'],'a'*64)
  self.assertEqual((json.dumps(value,separators=(',',':'))+'\n').encode(),writes[1][2])
  self.assertIn(('termios',0),events)
 def test_invalid_scope_or_permissions_never_write_serial(self):
  for mode in ['wrong-instance','wrong-id','unowned-key','writable-key','writable-parent','repeat','unprivileged','wrong-device','partial-intent']:
   with self.subTest(mode=mode):
    events,error=self.run_producer(mode);self.assertIsNotNone(error)
    self.assertFalse(any(e[0]=='write' and e[1]=='/dev/ttyS3' for e in events))
 def test_partial_serial_write_is_not_retried(self):
  events,error=self.run_producer('partial-serial');self.assertIsNotNone(error)
  self.assertEqual(sum(e[0]=='write' and e[1]=='/dev/ttyS3' for e in events),1)
if __name__=='__main__':unittest.main()
