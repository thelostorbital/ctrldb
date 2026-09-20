# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0

# Embedded first-boot program. Scope constants are supplied by the plan renderer.
# Run only on a fresh trusted image before admitting any untrusted workload.
import base64,json,os,stat,termios,urllib.request
class NoRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,req,fp,code,msg,headers,newurl): return None
def metadata(path):
 request=urllib.request.Request("http://169.254.169.254/computeMetadata/v1/"+path,headers={"Metadata-Flavor":"Google"})
 opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
 with opener.open(request,timeout=5) as response:
  if response.headers.get("Metadata-Flavor")!="Google": raise RuntimeError("metadata provenance")
  value=response.read(1025)
  if len(value)>1024: raise RuntimeError("metadata size")
  return value.decode("ascii")
def main():
 if os.geteuid()!=0 or len(NONCE)!=64 or any(c not in "0123456789abcdef" for c in NONCE): raise RuntimeError("bootstrap input")
 if metadata("project/project-id")!=PROJECT or metadata("instance/name")!=NAME or metadata("instance/zone").split("/")[-1]!=ZONE: raise RuntimeError("bootstrap scope")
 ident=metadata("instance/id")
 if not ident.isascii() or not ident.isdigit() or not 0<int(ident)<2**64 or str(int(ident))!=ident: raise RuntimeError("instance incarnation")
 # This producer is only valid before admitting any untrusted guest workloads.
 # The trusted image and root-owned SSH directory remain creation prerequisites.
 for parent in ["/etc","/etc/ssh","/var","/var/lib"]:
  s=os.lstat(parent)
  if not stat.S_ISDIR(s.st_mode) or s.st_uid!=0 or s.st_mode&0o022: raise RuntimeError("host key directory")
 fd=os.open("/etc/ssh/ssh_host_ed25519_key.pub",os.O_RDONLY|os.O_NOFOLLOW)
 try:
  s=os.fstat(fd)
  if not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_mode&0o022 or s.st_size>1024: raise RuntimeError("host key file")
  public=os.read(fd,1025).decode("ascii").split()
 finally: os.close(fd)
 if len(public) not in (2,3) or public[0]!="ssh-ed25519": raise RuntimeError("host key format")
 wire=base64.b64decode(public[1],validate=True)
 if base64.b64encode(wire).decode("ascii")!=public[1] or len(wire)!=51 or wire[:19]!=bytes.fromhex("0000000b7373682d6564323535313900000020"): raise RuntimeError("host key encoding")
 record={"schema":"BootstrapHostKeyV1","instanceId":ident,"nonce":NONCE,"publicKey":"ssh-ed25519 "+public[1]+"\n"}
 encoded=(json.dumps(record,separators=(",",":"))+"\n").encode("ascii")
 # A durable create-only marker precedes dispatch. An ambiguous write must not
 # be retried after reboot. The controller must investigate a missing record.
 os.mkdir("/var/lib/ctrldb-login-bootstrap",0o700)
 parent=os.open("/var/lib",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
 try: os.fsync(parent)
 finally: os.close(parent)
 marker=os.open("/var/lib/ctrldb-login-bootstrap/announcement",os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
 try:
  if os.write(marker,encoded)!=len(encoded): raise RuntimeError("intent write")
  os.fsync(marker)
 finally: os.close(marker)
 directory=os.open("/var/lib/ctrldb-login-bootstrap",os.O_RDONLY|os.O_DIRECTORY)
 try: os.fsync(directory)
 finally: os.close(directory)
 serial=os.open("/dev/ttyS3",os.O_WRONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 try:
  s=os.fstat(serial)
  if not stat.S_ISCHR(s.st_mode) or s.st_uid!=0 or os.major(s.st_rdev)!=4 or os.minor(s.st_rdev)!=67: raise RuntimeError("serial device")
  attributes=termios.tcgetattr(serial)
  attributes[1] &= ~termios.OPOST
  termios.tcsetattr(serial,termios.TCSANOW,attributes)
  if os.write(serial,encoded)!=len(encoded): raise RuntimeError("ambiguous serial write")
 finally: os.close(serial)
if __name__=="__main__": main()
