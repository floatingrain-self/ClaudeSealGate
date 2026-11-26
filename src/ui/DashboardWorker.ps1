# Panel-only owned worker. No scheduled task or guard process is attached to this job.
if(-not ('DashboardProcess' -as [type])){
 Add-Type -TypeDefinition @'
using System;using System.IO;using System.Text;using System.Threading;using System.Runtime.InteropServices;using Microsoft.Win32.SafeHandles;
static class DashboardNative {
 [StructLayout(LayoutKind.Sequential)] internal struct SA {public int Length;public IntPtr Descriptor;public int Inherit;}
 [StructLayout(LayoutKind.Sequential)] internal struct SI {
  public int cb;public IntPtr reserved,desktop,title;public uint x,y,xSize,ySize,xChars,yChars,fill,flags;public ushort show,reservedBytes;public IntPtr reserved2,input,output,error;
 }
 [StructLayout(LayoutKind.Sequential)] internal struct SIX {public SI Startup;public IntPtr Attributes;}
 [StructLayout(LayoutKind.Sequential)] internal struct PI {public IntPtr Process,Thread;public int Pid,Tid;}
 [StructLayout(LayoutKind.Sequential)] internal struct BASICLIMIT {public long ProcessTime,JobTime;public uint Flags;public UIntPtr MinWorking,MaxWorking;public uint Active;public UIntPtr Affinity;public uint Priority,Scheduling;}
 [StructLayout(LayoutKind.Sequential)] internal struct IOCOUNT {public ulong ReadOps,WriteOps,OtherOps,ReadBytes,WriteBytes,OtherBytes;}
 [StructLayout(LayoutKind.Sequential)] internal struct LIMIT {public BASICLIMIT Basic;public IOCOUNT Io;public UIntPtr ProcessMemory,JobMemory,PeakProcessMemory,PeakJobMemory;}
 [StructLayout(LayoutKind.Sequential)] internal struct MEMORY {public uint Size,Faults;public UIntPtr PeakWorking,Working,PeakPaged,Paged,PeakNonPaged,NonPaged,Pagefile,PeakPagefile;}
 [DllImport("kernel32.dll",SetLastError=true)] internal static extern bool CreatePipe(out IntPtr read,out IntPtr write,ref SA security,uint size);
 [DllImport("kernel32.dll",SetLastError=true)] internal static extern bool SetHandleInformation(IntPtr h,uint mask,uint flags);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] internal static extern IntPtr CreateFile(string name,uint access,uint share,ref SA security,uint creation,uint flags,IntPtr template);
 [DllImport("kernel32.dll",SetLastError=true)] internal static extern bool CloseHandle(IntPtr handle);
 [DllImport("kernel32.dll",SetLastError=true)] internal static extern bool InitializeProcThreadAttributeList(IntPtr attributes,int count,int flags,ref IntPtr bytes);
 [DllImport("kernel32.dll",SetLastError=true)] internal static extern bool UpdateProcThreadAttribute(IntPtr list,uint flags,IntPtr key,IntPtr value,IntPtr bytes,IntPtr previous,IntPtr returned);
 [DllImport("kernel32.dll")] internal static extern void DeleteProcThreadAttributeList(IntPtr attributes);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] internal static extern bool CreateProcess(string app,StringBuilder args,IntPtr processSecurity,IntPtr threadSecurity,bool inherit,uint flags,IntPtr environment,string cwd,ref SIX startup,out PI process);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] internal static extern IntPtr CreateJobObject(IntPtr security,string name);
 [DllImport("kernel32.dll",SetLastError=true)] internal static extern bool SetInformationJobObject(IntPtr job,int info,ref LIMIT data,uint size);
 [DllImport("kernel32.dll",SetLastError=true)] internal static extern bool IsProcessInJob(IntPtr process,IntPtr job,out bool member);
 [DllImport("kernel32.dll",SetLastError=true)] internal static extern bool TerminateJobObject(IntPtr job,uint code);
 [DllImport("kernel32.dll",SetLastError=true)] internal static extern bool TerminateProcess(IntPtr process,uint code);
 [DllImport("kernel32.dll",SetLastError=true)] internal static extern uint ResumeThread(IntPtr thread);
 [DllImport("kernel32.dll",SetLastError=true)] internal static extern uint WaitForSingleObject(IntPtr handle,uint wait);
 [DllImport("kernel32.dll",SetLastError=true)] internal static extern bool GetExitCodeProcess(IntPtr process,out uint code);
 [DllImport("kernel32.dll",SetLastError=true)] internal static extern bool ProcessIdToSessionId(int pid,out int session);
 [DllImport("kernel32.dll",SetLastError=true)] internal static extern bool GetProcessTimes(IntPtr process,out long created,out long exited,out long kernel,out long user);
 [DllImport("psapi.dll",SetLastError=true)] internal static extern bool GetProcessMemoryInfo(IntPtr process,ref MEMORY memory,uint size);
 [DllImport("kernel32.dll")] internal static extern IntPtr GetConsoleWindow();
 [DllImport("kernel32.dll")] internal static extern uint SetErrorMode(uint mode);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] internal static extern uint GetSystemDirectory(StringBuilder path,uint size);
 internal static void Check(bool value,string operation){if(!value)throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(),operation);}
 internal static void Close(ref IntPtr handle){if(handle!=IntPtr.Zero && handle!=new IntPtr(-1)){CloseHandle(handle);}handle=IntPtr.Zero;}
}
public sealed class DashboardProcess:IDisposable {
 IntPtr job;DashboardNative.PI child;Thread reader;readonly object gate=new object();byte[] ring=new byte[8192];int count,next;bool completed;int exitCode;string stdout,stderr;Exception drainError;
 public int Id{get;private set;}public double CpuMs{get;private set;}public long PeakWorkingSetBytes{get;private set;}
 public bool HasExited{get{if(completed)return true;uint s=DashboardNative.WaitForSingleObject(child.Process,0);if(s!=0 && s!=258)throw new IOException("Process wait failed");return s==0;}}
 public int ExitCode{get{if(completed)return exitCode;uint code;if(!HasExited)throw new InvalidOperationException("Process running");DashboardNative.Check(DashboardNative.GetExitCodeProcess(child.Process,out code),"ReadExitCode");return unchecked((int)code);}}
 public string OutputTail{get{lock(gate){var bytes=new byte[count];for(int i=0;i<count;i++)bytes[i]=ring[(next-count+i+ring.Length)%ring.Length];return Encoding.UTF8.GetString(bytes);}}}
 public void Refresh(){}
 public void Kill(){if(job!=IntPtr.Zero)DashboardNative.Check(DashboardNative.TerminateJobObject(job,124),"TerminateOwnedTree");}
 void Drain(IntPtr handle){try{using(var h=new SafeFileHandle(handle,true))using(var s=new FileStream(h,FileAccess.Read,4096,false)){byte[] b=new byte[4096];int n;while((n=s.Read(b,0,b.Length))>0){lock(gate){for(int i=0;i<n;i++){ring[next]=b[i];next=(next+1)%ring.Length;if(count<ring.Length)count++;}}}}}catch(Exception e){drainError=e;}}
 public void Complete(){if(completed)return;if(!HasExited)throw new InvalidOperationException("Process running");exitCode=ExitCode;DashboardNative.Close(ref job);if(reader!=null && !reader.Join(1000))throw new IOException("Output drain incomplete");if(drainError!=null)throw new IOException("Output drain failed",drainError);
  long c,e,k,u;if(DashboardNative.GetProcessTimes(child.Process,out c,out e,out k,out u))CpuMs=(k+u)/10000.0;
  var memory=new DashboardNative.MEMORY();memory.Size=(uint)Marshal.SizeOf(typeof(DashboardNative.MEMORY));if(DashboardNative.GetProcessMemoryInfo(child.Process,ref memory,memory.Size))PeakWorkingSetBytes=(long)memory.PeakWorking.ToUInt64();
  string text=OutputTail;if(!String.IsNullOrEmpty(stdout))File.WriteAllText(stdout,text,new UTF8Encoding(false));if(!String.IsNullOrEmpty(stderr))File.WriteAllText(stderr,text,new UTF8Encoding(false));
  DashboardNative.Close(ref child.Process);completed=true;
 }
 public void Dispose(){if(completed)return;try{if(job!=IntPtr.Zero){DashboardNative.TerminateJobObject(job,125);DashboardNative.Close(ref job);}if(child.Process!=IntPtr.Zero){if(DashboardNative.WaitForSingleObject(child.Process,1000)!=0)throw new IOException("Owned child exit unverified");Complete();}}finally{DashboardNative.Close(ref child.Thread);DashboardNative.Close(ref child.Process);DashboardNative.Close(ref job);completed=true;}}
 public static DashboardProcess Start(string engine,string args,string cwd,string stdout,string stderr){
  var owner=new DashboardProcess();owner.stdout=stdout;owner.stderr=stderr;IntPtr read=IntPtr.Zero,write=IntPtr.Zero,input=IntPtr.Zero,attrs=IntPtr.Zero,handles=IntPtr.Zero,jobs=IntPtr.Zero;bool attrsReady=false,adopted=false;
  try{owner.job=DashboardNative.CreateJobObject(IntPtr.Zero,null);DashboardNative.Check(owner.job!=IntPtr.Zero,"CreateOwnedJob");var limit=new DashboardNative.LIMIT();limit.Basic.Flags=0x2000;DashboardNative.Check(DashboardNative.SetInformationJobObject(owner.job,9,ref limit,(uint)Marshal.SizeOf(typeof(DashboardNative.LIMIT))),"KillOnClose");
   var sa=new DashboardNative.SA();sa.Length=Marshal.SizeOf(typeof(DashboardNative.SA));sa.Inherit=1;DashboardNative.Check(DashboardNative.CreatePipe(out read,out write,ref sa,0),"CreateOutputPipe");DashboardNative.Check(DashboardNative.SetHandleInformation(read,1,0),"NoReadInheritance");input=DashboardNative.CreateFile("NUL",0x80000000,3,ref sa,3,0,IntPtr.Zero);DashboardNative.Check(input!=new IntPtr(-1),"NullInput");
   IntPtr bytes=IntPtr.Zero;DashboardNative.InitializeProcThreadAttributeList(IntPtr.Zero,2,0,ref bytes);attrs=Marshal.AllocHGlobal(bytes);DashboardNative.Check(DashboardNative.InitializeProcThreadAttributeList(attrs,2,0,ref bytes),"InitializeAttributes");attrsReady=true;
   handles=Marshal.AllocHGlobal(IntPtr.Size*2);Marshal.WriteIntPtr(handles,0,input);Marshal.WriteIntPtr(handles,IntPtr.Size,write);DashboardNative.Check(DashboardNative.UpdateProcThreadAttribute(attrs,0,new IntPtr(0x20002),handles,new IntPtr(IntPtr.Size*2),IntPtr.Zero,IntPtr.Zero),"InheritedHandleList");
   jobs=Marshal.AllocHGlobal(IntPtr.Size);Marshal.WriteIntPtr(jobs,owner.job);DashboardNative.Check(DashboardNative.UpdateProcThreadAttribute(attrs,0,new IntPtr(0x2000D),jobs,new IntPtr(IntPtr.Size),IntPtr.Zero,IntPtr.Zero),"AtomicOwnedJobList");
   var si=new DashboardNative.SIX();si.Startup.cb=Marshal.SizeOf(typeof(DashboardNative.SIX));si.Attributes=attrs;si.Startup.flags=0x100;si.Startup.input=input;si.Startup.output=write;si.Startup.error=write;
   DashboardNative.Check(DashboardNative.CreateProcess(engine,new StringBuilder("\""+engine+"\" "+args),IntPtr.Zero,IntPtr.Zero,true,0x08080004,IntPtr.Zero,cwd,ref si,out owner.child),"CreateOwnedNoConsole");
   bool member;DashboardNative.Check(DashboardNative.IsProcessInJob(owner.child.Process,owner.job,out member)&&member,"VerifyOwnedJob");owner.Id=owner.child.Pid;
   DashboardNative.Close(ref write);DashboardNative.Close(ref input);IntPtr transfer=read;read=IntPtr.Zero;owner.reader=new Thread(delegate(){owner.Drain(transfer);});owner.reader.IsBackground=true;owner.reader.Start();DashboardNative.Check(DashboardNative.ResumeThread(owner.child.Thread)!=0xffffffff,"ResumeOwnedChild");DashboardNative.Close(ref owner.child.Thread);adopted=true;return owner;
  }finally{DashboardNative.Close(ref write);DashboardNative.Close(ref input);DashboardNative.Close(ref read);if(attrsReady)DashboardNative.DeleteProcThreadAttributeList(attrs);if(attrs!=IntPtr.Zero)Marshal.FreeHGlobal(attrs);if(handles!=IntPtr.Zero)Marshal.FreeHGlobal(handles);if(jobs!=IntPtr.Zero)Marshal.FreeHGlobal(jobs);if(!adopted)owner.Dispose();}
 }
}

'@
}
function Start-DashboardProcess {
 param([string]$FilePath,[string]$ArgumentList,[switch]$NoNewWindow,[switch]$PassThru,[string]$RedirectStandardOutput='',[string]$RedirectStandardError='')
 $expected=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
 if(-not $NoNewWindow -or [IO.Path]::GetFullPath($FilePath) -ine [IO.Path]::GetFullPath($expected)){throw 'Only native silent PowerShell workers are allowed'}
 [DashboardProcess]::Start($expected,$ArgumentList,$PSScriptRoot,$RedirectStandardOutput,$RedirectStandardError)
}
