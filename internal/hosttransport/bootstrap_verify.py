# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
# Fixed read-only verifier invoked through the pinned SSH transport.
import hashlib,json,os,re,stat,sys
bundle,key_hash,signature_hash,result_hash,operation,stack=sys.argv[1:]
assert re.fullmatch(r"ctrldb(?:-[a-z0-9][a-z0-9-]{0,39})?",stack)
assert all(re.fullmatch("[0-9a-f]{64}",v) for v in [bundle,key_hash,signature_hash,result_hash])
assert re.fullmatch("op-[0-9a-f]{16}",operation)
assert os.geteuid()==0
opened=[]
snapshot={}
def directory(name,parent=None):
 fd=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent)
 opened.append(fd)
 info=os.fstat(fd)
 assert info.st_uid==0 and info.st_gid==0 and stat.S_IMODE(info.st_mode)&0o022==0
 snapshot[name]=[info.st_dev,info.st_ino,stat.S_IMODE(info.st_mode)]
 return fd
def read(name,parent,mode,maximum):
 fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=parent)
 try:
  info=os.fstat(fd)
  assert stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_gid==0 and stat.S_IMODE(info.st_mode)==mode and info.st_size<=maximum
  chunks=[]
  count=0
  while count<=maximum:
   chunk=os.read(fd,min(65536,maximum+1-count))
   if not chunk:break
   chunks.append(chunk)
   count+=len(chunk)
  data=b"".join(chunks)
  assert len(data)==info.st_size and len(data)<=maximum
  snapshot[name]=[info.st_dev,info.st_ino,mode,len(data),hashlib.sha256(data).hexdigest()]
  return data
 finally:os.close(fd)
try:
 parent=directory("/opt")
 root=directory(stack,parent)
 assert stat.S_IMODE(os.fstat(root).st_mode)==0o700
 assert os.readlink("bin",dir_fd=root)==".release-"+bundle
 release=directory(".release-"+bundle,root)
 assert stat.S_IMODE(os.fstat(release).st_mode)==0o700
 manifest=read("release-manifest.json",release,0o640,65536)
 assert hashlib.sha256(manifest).hexdigest()==bundle
 public=read("release-key.pem",release,0o640,4096)
 assert hashlib.sha256(public).hexdigest()==key_hash
 signature=read("release-manifest.sig",release,0o640,256)
 assert hashlib.sha256(signature).hexdigest()==signature_hash
 installation=json.loads(read("INSTALLATION.json",release,0o640,1024))
 assert installation==dict(Schema="HostInstallationV1",Digest=bundle)
 document=json.loads(manifest)
 scripts=directory("scripts",release)
 assert stat.S_IMODE(os.fstat(scripts).st_mode)==0o700
 for item in document["files"]:
  name=item["name"]
  if name.startswith("scripts/"):
   assert re.fullmatch(r"scripts/(mdb|host)-[a-z0-9-]{1,60}\.js",name)
   data=read(name.split("/")[1],scripts,item["mode"],128*1024*1024)
  else:
   assert name in ["ctrldb-agent","ctrldb-run","AGENT-CHECKSUMS.txt"]
   data=read(name,release,item["mode"],128*1024*1024)
  assert hashlib.sha256(data).hexdigest()==item["sha256"]
 result=read(".ctrldb-"+operation+".result.json",parent,0o600,8192)
 assert hashlib.sha256(result).hexdigest()==result_hash
 intent=json.loads(read(".ctrldb-"+operation+".intent.json",parent,0o600,8192))
 assert intent["state"]=="intent" and intent["operation"]==operation and intent["digest"]==bundle and intent["stack"]==stack and not intent["stackCreated"]
 print(json.dumps(dict(Schema="HostInstallationVerificationV1",ManifestSHA256=bundle,PublicKeySHA256=key_hash,SignatureSHA256=signature_hash,ResultSHA256=result_hash,Files=len(document["files"]),SnapshotSHA256=hashlib.sha256(json.dumps(snapshot,sort_keys=True).encode()).hexdigest()),separators=(",",":")))
finally:
 for fd in reversed(opened):os.close(fd)
