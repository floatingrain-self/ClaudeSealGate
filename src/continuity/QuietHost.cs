using System;
using System.IO;
using System.Text;
using System.Diagnostics;
using System.Threading;
using System.Runtime.InteropServices;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

[DataContract] sealed class HostReceipt {
 [DataMember] public int Schema=1;
 [DataMember] public string Utc,Code,Error="",ScriptSha256,OwnerSid,OutputTail="";
 [DataMember] public int HostPid,ChildPid,SessionId,ChildSessionId,FinalExitCode;
 [DataMember] public long ChildExitCode=-1,ConsoleWindow,OutputBytes,ParentPeakWorkingSetBytes,ChildPeakWorkingSetBytes;
 [DataMember] public double DurationMs,ParentCpuMs,ChildCpuMs;
 [DataMember] public int BudgetMs;
 [DataMember] public bool Admin,OutputDrainCompleted,ChildExitVerified;
}
sealed class Refusal:Exception {
 internal readonly string Code;
 internal Refusal(string code,string message):base(message){Code=code;}
}
static class Native {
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
 [StructLayout(LayoutKind.Sequential)] internal struct FILEINFO {public uint Attributes;public System.Runtime.InteropServices.ComTypes.FILETIME Created,Accessed,Written;public uint VolumeSerial,SizeHigh,SizeLow,Links,IndexHigh,IndexLow;}
 [DllImport("kernel32.dll",SetLastError=true)] internal static extern bool CreatePipe(out IntPtr read,out IntPtr write,ref SA security,uint size);
 [DllImport("kernel32.dll",SetLastError=true)] internal static extern bool SetHandleInformation(IntPtr h,uint mask,uint flags);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] internal static extern IntPtr CreateFile(string name,uint access,uint share,ref SA security,uint creation,uint flags,IntPtr template);
 [DllImport("kernel32.dll",EntryPoint="CreateFileW",CharSet=CharSet.Unicode,SetLastError=true)] internal static extern SafeFileHandle CreateFileInfo(string name,uint access,uint share,IntPtr security,uint creation,uint flags,IntPtr template);
 [DllImport("kernel32.dll",SetLastError=true)] internal static extern bool GetFileInformationByHandle(SafeFileHandle h,out FILEINFO info);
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
sealed class Tail {
 readonly byte[] ring=new byte[8192];int next,count;long total;readonly object gate=new object();
 internal bool Complete;internal string Error="";
 internal void Drain(IntPtr handle){
  try{using(var safe=new SafeFileHandle(handle,true))using(var stream=new FileStream(safe,FileAccess.Read,4096,false)){
   var bytes=new byte[4096];int length;
   while((length=stream.Read(bytes,0,bytes.Length))>0){lock(gate){for(int i=0;i<length;i++){ring[next]=bytes[i];next=(next+1)%ring.Length;if(count<ring.Length)count++;}total+=length;}}
  }}catch(Exception e){lock(gate){Error=e.GetType().Name;}}finally{lock(gate){Complete=true;}}
 }
 internal void Copy(HostReceipt receipt){lock(gate){var bytes=new byte[count];for(int i=0;i<count;i++)bytes[i]=ring[(next-count+i+ring.Length)%ring.Length];receipt.OutputTail=Encoding.UTF8.GetString(bytes);receipt.OutputBytes=total;receipt.OutputDrainCompleted=Complete && Error.Length==0;}}
}
static class QuietHost {
 static string NormRoot(string p){string full=Path.GetFullPath(p);if(full.Length==3 && full[1]==':' && full[2]==Path.DirectorySeparatorChar)return full;return full.TrimEnd(Path.DirectorySeparatorChar);}
 static string QuoteArg(string value){if(value==null)return "\"\"";var sb=new StringBuilder("\"");int bs=0;for(int i=0;i<value.Length;i++){char c=value[i];if(c=='\\'){bs++;continue;}if(c=='"'){sb.Append('\\',bs*2+1).Append('"');bs=0;continue;}if(bs>0){sb.Append('\\',bs);bs=0;}sb.Append(c);}if(bs>0)sb.Append('\\',bs*2);return sb.Append('"').ToString();}
 static void PlainFile(string path){if((File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0)throw new Refusal("source-unverified","Linked path refused");}
 static void PlainAncestors(string path){
  string cur=NormRoot(path);
  for(int guard=0;!String.IsNullOrEmpty(cur)&&guard<64;guard++){
   if(Directory.Exists(cur)||File.Exists(cur))PlainFile(cur);
   string parent=Path.GetDirectoryName(cur);
   if(String.IsNullOrEmpty(parent)||String.Equals(parent,cur,StringComparison.OrdinalIgnoreCase))break;
   cur=parent;
  }
 }
 static void VerifyRegularFileHandle(SafeFileHandle h){
  Native.FILEINFO info;Native.Check(Native.GetFileInformationByHandle(h,out info),"InspectTargetInfo");
  if((info.Attributes&0x400)!=0)throw new Refusal("source-unverified","Linked path refused");
  if((info.Attributes&0x10)!=0)throw new Refusal("source-unverified","Directory path refused");
  if(info.Links>1)throw new Refusal("source-unverified","Hard-linked file refused");
 }
 static void PlainRegularFile(string path){
  using(var h=Native.CreateFileInfo(path,0,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero)){
   if(h.IsInvalid){
    int err=Marshal.GetLastWin32Error();
    if(err==2||err==3)return;
    if(err==32||err==33)throw new IOException("Target file sharing violation",unchecked((int)(0x80070000u|(uint)err)));
    throw new Refusal("source-unverified","Unreadable target member");
   }
   VerifyRegularFileHandle(h);
  }
 }
 static string Hash(Stream stream){using(var sha=SHA256.Create()){return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-","");}}
 static void Save(string root,HostReceipt receipt){
  PlainAncestors(root);if(File.Exists(root))throw new Refusal("source-unverified","StateRoot is a file");
  if(!Directory.Exists(root))Directory.CreateDirectory(root);else PlainFile(root);
  receipt.Utc=DateTime.UtcNow.ToString("o");string path=Path.Combine(root,"guard-watchdog-host-status.json");string prev=path+".previous";
  string temp=path+"."+Process.GetCurrentProcess().Id+"."+Guid.NewGuid().ToString("N")+".tmp";
  try{using(var stream=new FileStream(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None)){new DataContractJsonSerializer(typeof(HostReceipt)).WriteObject(stream,receipt);stream.Flush(true);}
   for(int i=0;;i++){try{PlainRegularFile(path);PlainRegularFile(prev);if(File.Exists(path))File.Replace(temp,path,prev);else File.Move(temp,path);break;}catch(FileNotFoundException){if(i<3){Thread.Sleep(35);continue;}throw;}catch(IOException e){int code=e.HResult&65535;if(i<3 && (code==32 || code==33 || code==183)){Thread.Sleep(35);continue;}throw;}}
  }finally{if(File.Exists(temp))File.Delete(temp);}
 }
 static void Metrics(HostReceipt receipt,IntPtr child){
  using(var self=Process.GetCurrentProcess()){self.Refresh();receipt.ParentCpuMs=self.TotalProcessorTime.TotalMilliseconds;receipt.ParentPeakWorkingSetBytes=self.PeakWorkingSet64;}
  if(child!=IntPtr.Zero){long c,e,k,u;if(Native.GetProcessTimes(child,out c,out e,out k,out u))receipt.ChildCpuMs=(k+u)/10000.0;
   var memory=new Native.MEMORY();memory.Size=(uint)Marshal.SizeOf(typeof(Native.MEMORY));if(Native.GetProcessMemoryInfo(child,ref memory,memory.Size))receipt.ChildPeakWorkingSetBytes=(long)memory.PeakWorking.ToUInt64();}
 }
 [STAThread] static int Main(string[] args){
  Native.SetErrorMode(0x8003);var watch=Stopwatch.StartNew();var receipt=new HostReceipt();
  receipt.HostPid=Process.GetCurrentProcess().Id;receipt.SessionId=Process.GetCurrentProcess().SessionId;receipt.OwnerSid=WindowsIdentity.GetCurrent().User.Value;
  receipt.Admin=new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);receipt.ConsoleWindow=Native.GetConsoleWindow().ToInt64();receipt.BudgetMs=Bindings.BudgetMs;
  string codeRoot=NormRoot(Bindings.CodeRoot);string stateRoot=NormRoot(Bindings.StateRoot);IntPtr job=IntPtr.Zero,read=IntPtr.Zero,write=IntPtr.Zero,input=IntPtr.Zero,attributes=IntPtr.Zero,handleList=IntPtr.Zero,jobList=IntPtr.Zero;
  var child=new Native.PI();Thread reader=null;var tail=new Tail();FileStream sealedScript=null;bool assigned=false,attributesReady=false;int result=125;
  try{
   if(args.Length!=0)throw new Refusal("arguments-refused","No command-line targets accepted");
   string own=NormRoot(Path.GetDirectoryName(Process.GetCurrentProcess().MainModule.FileName));
   if(!String.Equals(own,codeRoot,StringComparison.OrdinalIgnoreCase))throw new Refusal("location-refused","Unexpected launcher directory");
   PlainAncestors(codeRoot);PlainAncestors(stateRoot);string script=Path.Combine(codeRoot,"Watch-ClaudeGuard.ps1");
   var scriptHandle=Native.CreateFileInfo(script,0x80000000u,1u,IntPtr.Zero,3u,0x00200000u,IntPtr.Zero);
   if(scriptHandle.IsInvalid){scriptHandle.Dispose();throw new Refusal("source-unverified","Unreadable watchdog script");}
   try{VerifyRegularFileHandle(scriptHandle);sealedScript=new FileStream(scriptHandle,FileAccess.Read);}catch{if(sealedScript==null)scriptHandle.Dispose();throw;}
   receipt.ScriptSha256=Hash(sealedScript);
   if(!String.Equals(receipt.ScriptSha256,Bindings.ScriptSha256,StringComparison.Ordinal))throw new Refusal("source-unverified","Pinned watchdog bytes differ");
   var system=new StringBuilder(32768);uint length=Native.GetSystemDirectory(system,(uint)system.Capacity);if(length==0 || length>=system.Capacity)throw new Refusal("system-path-unverified","System directory unavailable");
   string engine=Path.Combine(system.ToString(),"WindowsPowerShell\\v1.0\\powershell.exe");PlainFile(engine);
   job=Native.CreateJobObject(IntPtr.Zero,null);Native.Check(job!=IntPtr.Zero,"CreateJobObject");var limits=new Native.LIMIT();limits.Basic.Flags=0x2000;
   Native.Check(Native.SetInformationJobObject(job,9,ref limits,(uint)Marshal.SizeOf(typeof(Native.LIMIT))),"SetJobKillOnClose");
   var security=new Native.SA();security.Length=Marshal.SizeOf(typeof(Native.SA));security.Inherit=1;
   Native.Check(Native.CreatePipe(out read,out write,ref security,0),"CreateOutputPipe");Native.Check(Native.SetHandleInformation(read,1,0),"MakeReadNonInherited");
   input=Native.CreateFile("NUL",0x80000000,3,ref security,3,0,IntPtr.Zero);Native.Check(input!=new IntPtr(-1),"OpenNullInput");
   IntPtr bytes=IntPtr.Zero;Native.InitializeProcThreadAttributeList(IntPtr.Zero,2,0,ref bytes);if(bytes==IntPtr.Zero)throw new Refusal("launch-failed","Attribute size unavailable");
   attributes=Marshal.AllocHGlobal(bytes);Native.Check(Native.InitializeProcThreadAttributeList(attributes,2,0,ref bytes),"InitializeHandleList");attributesReady=true;
   handleList=Marshal.AllocHGlobal(IntPtr.Size*2);Marshal.WriteIntPtr(handleList,0,input);Marshal.WriteIntPtr(handleList,IntPtr.Size,write);
   Native.Check(Native.UpdateProcThreadAttribute(attributes,0,new IntPtr(0x20002),handleList,new IntPtr(IntPtr.Size*2),IntPtr.Zero,IntPtr.Zero),"ExplicitInheritedHandles");
   // JOB_LIST makes process creation and job membership atomic: a parent
   // death immediately after CreateProcess cannot abandon a suspended child.
   jobList=Marshal.AllocHGlobal(IntPtr.Size);Marshal.WriteIntPtr(jobList,job);
   Native.Check(Native.UpdateProcThreadAttribute(attributes,0,new IntPtr(0x2000D),jobList,new IntPtr(IntPtr.Size),IntPtr.Zero,IntPtr.Zero),"AtomicJobList");
   var startup=new Native.SIX();startup.Startup.cb=Marshal.SizeOf(typeof(Native.SIX));startup.Attributes=attributes;startup.Startup.flags=0x100;startup.Startup.input=input;startup.Startup.output=write;startup.Startup.error=write;
   var command=new StringBuilder(QuoteArg(engine)+" -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "+QuoteArg(script));
   if(!String.Equals(codeRoot,stateRoot,StringComparison.OrdinalIgnoreCase))
    command.Append(" -CodeRoot ").Append(QuoteArg(codeRoot)).Append(" -StateRoot ").Append(QuoteArg(stateRoot));
   Native.Check(Native.CreateProcess(engine,command,IntPtr.Zero,IntPtr.Zero,true,0x08080004,IntPtr.Zero,codeRoot,ref startup,out child),"CreateSuspendedNoConsole");
   bool member;Native.Check(Native.IsProcessInJob(child.Process,job,out member) && member,"VerifyAtomicJobMembership");assigned=true;receipt.ChildPid=child.Pid;
   int session;Native.Check(Native.ProcessIdToSessionId(child.Pid,out session),"QueryChildSession");receipt.ChildSessionId=session;
   if(session!=receipt.SessionId)throw new Refusal("session-unverified","Child moved to another session");
   Native.Close(ref write);Native.Close(ref input);IntPtr transferred=read;read=IntPtr.Zero;reader=new Thread(delegate(){tail.Drain(transferred);});reader.IsBackground=true;reader.Start();
   receipt.Code="running";Save(stateRoot,receipt);Native.Check(Native.ResumeThread(child.Thread)!=0xffffffff,"ResumeCheckingChild");Native.Close(ref child.Thread);
   while(true){uint wait=Native.WaitForSingleObject(child.Process,50);if(wait==0){uint exit;Native.Check(Native.GetExitCodeProcess(child.Process,out exit),"ReadChildExit");receipt.ChildExitCode=exit;result=unchecked((int)exit);receipt.Code="child-exit";break;}
    if(wait!=258)throw new Refusal("wait-unverified","Child wait failed");if(watch.ElapsedMilliseconds>=Bindings.BudgetMs){receipt.Code="timeout";result=124;Native.Check(Native.TerminateJobObject(job,124),"TerminateTimedOutJob");break;}
   }
  }catch(Refusal e){receipt.Code=e.Code;receipt.Error=e.Message;result=125;}
  catch(Exception e){receipt.Code="launch-failed";receipt.Error=e.GetType().Name+": "+e.Message;result=125;}
  finally{
   if(child.Process!=IntPtr.Zero && Native.WaitForSingleObject(child.Process,0)!=0){if(assigned)Native.TerminateJobObject(job,125);else Native.TerminateProcess(child.Process,125);}
   Native.Close(ref job);
   receipt.ChildExitVerified=child.Process==IntPtr.Zero || Native.WaitForSingleObject(child.Process,1000)==0;
   if(!receipt.ChildExitVerified){receipt.Code="cleanup-unverified";result=125;}
   Native.Close(ref write);Native.Close(ref input);Native.Close(ref read);Native.Close(ref child.Thread);
   if(reader!=null){reader.Join(1000);tail.Copy(receipt);if(!receipt.OutputDrainCompleted){receipt.Code="output-drain-unverified";result=125;}}
   Metrics(receipt,child.Process);Native.Close(ref child.Process);
   if(attributesReady)Native.DeleteProcThreadAttributeList(attributes);if(attributes!=IntPtr.Zero)Marshal.FreeHGlobal(attributes);if(handleList!=IntPtr.Zero)Marshal.FreeHGlobal(handleList);if(jobList!=IntPtr.Zero)Marshal.FreeHGlobal(jobList);if(sealedScript!=null)sealedScript.Dispose();
   receipt.DurationMs=watch.Elapsed.TotalMilliseconds;receipt.FinalExitCode=result;if(receipt.Error.Length>512)receipt.Error=receipt.Error.Substring(0,512);
   try{Save(stateRoot,receipt);}catch{result=125;}
  }
  return result;
 }
}
