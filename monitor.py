"""Read-only local resource samples and optional Windows audit counts."""
import json,os,shutil,subprocess,time,threading
from pathlib import Path
import psutil

def logins():
    if os.name!='nt':return None
    script=r"""
    $ErrorActionPreference='Stop'
    try {
      $since=(Get-Date).AddMinutes(-5)
      $rows=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625;StartTime=$since} -MaxEvents 1001)
      @{success=@($rows|Where-Object Id -eq 4624).Count;failed=@($rows|Where-Object Id -eq 4625).Count;capped=($rows.Count -gt 1000)} | ConvertTo-Json -Compress
    } catch {
      if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { '{"success":0,"failed":0,"capped":false}' }
      else {exit 2}
    }
    """
    try:
        raw=subprocess.check_output(['powershell.exe','-NoProfile','-NonInteractive','-Command',script],
            timeout=5,stderr=subprocess.DEVNULL,creationflags=subprocess.CREATE_NO_WINDOW)
        return json.loads(raw)
    except (ValueError,OSError,subprocess.SubprocessError):return None

class Monitor:
    def __init__(self):
        self.lock=threading.Lock()
        self.last=None
        self.audit=None
        self.next_read=0
    def read(self):
        with self.lock:
            if time.monotonic()>=self.next_read:
                self.audit=logins()
                self.next_read=time.monotonic()+60
            cpu=psutil.cpu_percent(interval=.15)
            ram=psutil.virtual_memory().percent
            disk=shutil.disk_usage(Path(__file__).resolve().parent)
            net=psutil.net_io_counters()
            now=time.monotonic()
            rates=[None,None]
            if net:
                if self.last:
                    elapsed=now-self.last[0]
                    if 0<elapsed<30:
                        rates=[round(max(0,x-y)/elapsed/1024,1) for x,y in zip((net.bytes_recv,net.bytes_sent),self.last[1:])]
                self.last=(now,net.bytes_recv,net.bytes_sent)
            return dict(cpu=cpu,ram=ram,disk=round(disk.used/disk.total*100,1),
                        down=rates[0],up=rates[1],audit=self.audit)
