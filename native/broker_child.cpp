// W1e: one native, non-elevated read-only candidate inspection.
// Child build: /DPI_W1E_CHILD /MT /std:c++17 /EHsc /guard:cf and /link
// /MANIFEST:EMBED /DEPENDENTLOADFLAG:0x800. No Python, GUI, commands or writers.
// Parent adapter: include after the W1d lease implementation in a trusted launcher TU.
// No CLI or production activation is provided. The W1d file is unchanged.
// The only prospective input is an internally resolved immutable plan + a held
// subject HANDLE; the GUI must never construct this record or provide a handle.
#ifdef PI_USE_TRUSTED_NATIVE_WORKER_PIN
#error W1e is fixture-only: release activation is intentionally not implemented.
#endif
#if !defined(_WIN64) || defined(_DLL)
#error x64 static-runtime build required
#endif
#if defined(PI_W1E_CHILD) && (defined(PI_W1E_FIXTURE) || defined(PI_NATIVE_EMBED_FOR_TEST) || defined(PI_USE_TRUSTED_RELEASE_PIN))
#error child, fixture and distributor roles are separate
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winternl.h>
#include <bcrypt.h>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <set>
#include <string>
#include <vector>
#pragma comment(lib,"Advapi32.lib")

namespace pi::w1e {
struct Refused {};
static void need(bool v){if(!v)throw Refused{};}
struct H {
    HANDLE h=nullptr;
    explicit H(HANDLE v=nullptr):h(v){} H(const H&)=delete;H&operator=(const H&)=delete;
    ~H(){reset();}void reset(){if(h&&h!=INVALID_HANDLE_VALUE){CloseHandle(h);h=nullptr;}}
};
enum Intent: uint32_t {inspect_quarantine=1,inspect_restore=2};
enum Status: uint32_t {matched=1,stale=2};
constexpr uint32_t version=1,request_tag=0x31514950,reply_tag=0x31524950;
constexpr DWORD target_rights=FILE_READ_ATTRIBUTES|SYNCHRONIZE;
using Id=std::array<uint8_t,16>;
static bool nonzero(const Id& id){for(auto b:id)if(b)return true;return false;}
static bool sid_equal(const std::vector<BYTE>& a,const std::vector<BYTE>& b){return a==b;}
struct Stamp {uint64_t volume;Id file;uint64_t size;int64_t last_write;};
struct Subject {uint32_t intent;uint32_t reserved;Id plan,generation,subject;Stamp expected;};
struct Request {uint32_t tag,ver;Id nonce;uint64_t target;Subject plan;};
struct Receipt {uint32_t tag,ver,status,intent;Id nonce,plan,generation,subject;Stamp observed;};
static_assert(sizeof(Stamp)==40&&sizeof(Subject)==96&&sizeof(Request)==128&&sizeof(Receipt)==120,"fixed private ABI");
static bool exact(const Stamp&a,const Stamp&b){return a.volume==b.volume&&a.file==b.file&&a.size==b.size&&a.last_write==b.last_write;}
static bool valid(const Subject&p){return (p.intent==inspect_quarantine||p.intent==inspect_restore)&&
    !p.reserved&&nonzero(p.plan)&&nonzero(p.generation)&&nonzero(p.subject)&&p.expected.volume&&nonzero(p.expected.file);}
struct Identity {std::vector<BYTE> sid;DWORD session;LUID auth;bool interactive;};
static Identity identity(HANDLE process){
    HANDLE raw{};need(OpenProcessToken(process,TOKEN_QUERY,&raw)!=FALSE);H token(raw);
    DWORD n=0,ses=0;TOKEN_STATISTICS stat{};TOKEN_ELEVATION high{};
    need(GetTokenInformation(raw,TokenSessionId,&ses,sizeof(ses),&n)&&n==sizeof(ses)&&ses);
    need(GetTokenInformation(raw,TokenStatistics,&stat,sizeof(stat),&n)&&n==sizeof(stat));
    need(GetTokenInformation(raw,TokenElevation,&high,sizeof(high),&n)&&n==sizeof(high)&&!high.TokenIsElevated);
    auto info=[&](TOKEN_INFORMATION_CLASS kind){DWORD size=0;
        need(!GetTokenInformation(raw,kind,nullptr,0,&size)&&GetLastError()==ERROR_INSUFFICIENT_BUFFER&&size&&size<=65536);
        std::vector<BYTE> v(size);need(GetTokenInformation(raw,kind,v.data(),size,&n)&&n<=size);return v;};
    auto user=info(TokenUser),level=info(TokenIntegrityLevel);auto sid=reinterpret_cast<TOKEN_USER*>(user.data())->User.Sid;
    auto il=reinterpret_cast<TOKEN_MANDATORY_LABEL*>(level.data())->Label.Sid;
    need(IsValidSid(sid)&&IsValidSid(il)&&*GetSidSubAuthorityCount(il)>0);
    need(*GetSidSubAuthority(il,*GetSidSubAuthorityCount(il)-1)<SECURITY_MANDATORY_HIGH_RID);
    std::vector<BYTE> copy(GetLengthSid(sid));need(CopySid(DWORD(copy.size()),copy.data(),sid)!=FALSE);
    return {std::move(copy),ses,stat.AuthenticationId,true};
}
static void no_thread_token(){HANDLE h{};if(OpenThreadToken(GetCurrentThread(),TOKEN_QUERY,TRUE,&h)){CloseHandle(h);throw Refused{};}
    need(GetLastError()==ERROR_NO_TOKEN);}
static bool same(const Identity&a,const Identity&b){return a.interactive&&b.interactive&&a.session==b.session&&
    a.auth.LowPart==b.auth.LowPart&&a.auth.HighPart==b.auth.HighPart&&sid_equal(a.sid,b.sid);}
static std::wstring sysfolder(bool windows){
    wchar_t p[32768]{};auto n=windows?GetSystemWindowsDirectoryW(p,32768):GetSystemDirectoryW(p,32768);
    need(n>3&&n<32768&&p[1]==L':'&&p[2]==L'\\');return {p,n};
}
static bool eq(const std::wstring&a,const std::wstring&b){return CompareStringOrdinal(a.c_str(),-1,b.c_str(),-1,TRUE)==CSTR_EQUAL;}
static Stamp physical(HANDLE h){
    need(h&&h!=INVALID_HANDLE_VALUE&&GetFileType(h)==FILE_TYPE_DISK);
    FILE_ID_INFO id{};FILE_BASIC_INFO base{};FILE_STANDARD_INFO st{};FILE_ATTRIBUTE_TAG_INFO att{};
    need(GetFileInformationByHandleEx(h,FileIdInfo,&id,sizeof(id))&&GetFileInformationByHandleEx(h,FileBasicInfo,&base,sizeof(base))
         &&GetFileInformationByHandleEx(h,FileStandardInfo,&st,sizeof(st))&&GetFileInformationByHandleEx(h,FileAttributeTagInfo,&att,sizeof(att)));
    need(!st.Directory&&!st.DeletePending&&st.NumberOfLinks==1&&st.EndOfFile.QuadPart>=0&&id.VolumeSerialNumber&&
         !(att.FileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_ENCRYPTED|FILE_ATTRIBUTE_OFFLINE)));
    wchar_t fs[32]{};need(GetVolumeInformationByHandleW(h,nullptr,0,nullptr,nullptr,nullptr,fs,32)&&wcscmp(fs,L"NTFS")==0);
    Stamp s{id.VolumeSerialNumber,{},uint64_t(st.EndOfFile.QuadPart),base.LastWriteTime.QuadPart};
    memcpy(s.file.data(),id.FileId.Identifier,16);need(nonzero(s.file));return s;
}
static void exact_access(HANDLE h){
    using Query=NTSTATUS (NTAPI*)(HANDLE,PIO_STATUS_BLOCK,PVOID,ULONG,FILE_INFORMATION_CLASS);
    auto q=reinterpret_cast<Query>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtQueryInformationFile"));
    IO_STATUS_BLOCK io{};ACCESS_MASK granted{};
    need(q&&q(h,&io,&granted,sizeof(granted),static_cast<FILE_INFORMATION_CLASS>(8))>=0&&granted==target_rights);
}
static void mitigations(HANDLE process){
    PROCESS_MITIGATION_IMAGE_LOAD_POLICY image{};PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY ext{};
    PROCESS_MITIGATION_DYNAMIC_CODE_POLICY dyn{};
    need(GetProcessMitigationPolicy(process,ProcessImageLoadPolicy,&image,sizeof(image))&&image.NoRemoteImages&&image.NoLowMandatoryLabelImages&&image.PreferSystem32Images);
    need(GetProcessMitigationPolicy(process,ProcessExtensionPointDisablePolicy,&ext,sizeof(ext))&&ext.DisableExtensionPoints);
    need(GetProcessMitigationPolicy(process,ProcessDynamicCodePolicy,&dyn,sizeof(dyn))&&dyn.ProhibitDynamicCode);
}
#if defined(PI_W1E_CHILD)
static void clean_context(){
    no_thread_token();(void)identity(GetCurrentProcess());mitigations(GetCurrentProcess());
    need(SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)!=FALSE);
    const auto win=sysfolder(true),sys=sysfolder(false);wchar_t cwd[32768]{};auto n=GetCurrentDirectoryW(32768,cwd);
    need(n&&n<32768&&eq(cwd,sys));
    LPWCH raw=GetEnvironmentStringsW();need(raw);struct Cleanup{LPWCH p;~Cleanup(){FreeEnvironmentStringsW(p);}} cleanup{raw};
    bool path=false,root=false,windir=false;
    for(const wchar_t* p=raw;*p;p+=wcslen(p)+1){
        std::wstring e=p;if(eq(e,L"PATH="+sys)){need(!path);path=true;}
        else if(eq(e,L"SystemRoot="+win)){need(!root);root=true;}
        else if(eq(e,L"windir="+win)){need(!windir);windir=true;}
        else throw Refused{};
    }
    need(path&&root&&windir);
}
static int child(){
    try{
        clean_context();HANDLE input=GetStdHandle(STD_INPUT_HANDLE),output=GetStdHandle(STD_OUTPUT_HANDLE);
        need(GetFileType(input)==FILE_TYPE_PIPE&&GetFileType(output)==FILE_TYPE_PIPE);
        Request req{};DWORD n=0;
        need(ReadFile(input,&req,sizeof(req),&n,nullptr)&&n==sizeof(req)&&req.tag==request_tag&&req.ver==version&&
             valid(req.plan)&&nonzero(req.nonce)&&req.target&&req.target!=UINT64_MAX);
        HANDLE target=reinterpret_cast<HANDLE>(static_cast<uintptr_t>(req.target));need(target!=input&&target!=output);
        exact_access(target);auto result=physical(target);
        Receipt reply{reply_tag,version,stale,req.plan.intent,req.nonce,req.plan.plan,req.plan.generation,req.plan.subject,{}};
        if(exact(result,req.plan.expected)){reply.status=matched;reply.observed=result;}
        need(WriteFile(output,&reply,sizeof(reply),&n,nullptr)&&n==sizeof(reply));return 0;
    }catch(...){return 78;}
}
#elif defined(PI_W1E_FIXTURE)
#ifndef PI_NATIVE_EMBED_FOR_TEST
#error Synthetic caller only; never build the fixture with a release pin.
#endif
// Parent TU must include the W1d bootstrap types before this adapter. In the
// release build the corresponding seam is unavailable.
#pragma comment(lib,"Bcrypt.lib")
static std::wstring path_of(HANDLE h,DWORD volume_form){
    wchar_t p[32768]{};auto n=GetFinalPathNameByHandleW(h,p,32768,FILE_NAME_NORMALIZED|volume_form);
    need(n>7&&n<32764);std::wstring full(p,n);need(full.find(L'"')==full.npos);
    auto sep=full.rfind(L'\\');need(sep!=full.npos&&eq(full.substr(sep+1),L"pi-broker.exe"));
    if(volume_form==VOLUME_NAME_GUID){
        need(full.size()>49&&full.rfind(L"\\\\?\\Volume{",0)==0&&full[47]==L'}'&&full[48]==L'\\');
        for(size_t i=0;i<36;i++){auto c=full[11+i];
            if(i==8||i==13||i==18||i==23)need(c==L'-');
            else need((c>=L'0'&&c<=L'9')||(c>=L'a'&&c<=L'f')||(c>=L'A'&&c<=L'F'));}
    }else if(volume_form==VOLUME_NAME_DOS){
        need(full.rfind(L"\\\\?\\",0)==0&&full.size()>7&&full[4]>=L'A'&&full[4]<=L'Z'&&full[5]==L':'&&full[6]==L'\\');
        need(full.find(L':',6)==full.npos);
    }else need(volume_form==VOLUME_NAME_NT&&full.rfind(L"\\Device\\",0)==0);
    return full;
}
static HANDLE single_image(const Lease& lease){
    HANDLE file=nullptr;for(const auto& kept:lease.handles){
        FILE_STANDARD_INFO info{};need(kept.valid()&&GetFileInformationByHandleEx(kept.h,FileStandardInfo,&info,sizeof(info)));
        if(!info.Directory){need(!file);file=kept.h;}
    }
    need(file);return file;
}
// Inspect raw, read-only mapped PE bytes. Never map as a DLL or execute here.
// Combined with the dedicated independently pinned native *source build*; an
// import list alone cannot justify trusting arbitrary code or dynamic loads.
static void native_pe(HANDLE file){
    LARGE_INTEGER size{};need(GetFileSizeEx(file,&size)&&size.QuadPart>0&&size.QuadPart<=16*1024*1024);
    H m(CreateFileMappingW(file,nullptr,PAGE_READONLY,0,0,nullptr));need(m.h);
    auto bytes=static_cast<const unsigned char*>(MapViewOfFile(m.h,FILE_MAP_READ,0,0,0));need(bytes);
    struct View{const void* p;~View(){UnmapViewOfFile(p);}} v{bytes};auto end=size_t(size.QuadPart);
    auto range=[&](uint64_t at,size_t len){need(at<=end&&len<=end-size_t(at));return bytes+size_t(at);};
    IMAGE_DOS_HEADER dos{};memcpy(&dos,range(0,sizeof(dos)),sizeof(dos));
    need(dos.e_magic==IMAGE_DOS_SIGNATURE&&dos.e_lfanew>=0&&dos.e_lfanew<=0x100000);
    IMAGE_NT_HEADERS64 nt{};auto off=size_t(dos.e_lfanew);memcpy(&nt,range(off,sizeof(nt)),sizeof(nt));
    auto& header=nt.OptionalHeader;auto& fh=nt.FileHeader;
    need(nt.Signature==IMAGE_NT_SIGNATURE&&fh.Machine==IMAGE_FILE_MACHINE_AMD64&&!(fh.Characteristics&IMAGE_FILE_DLL)&&
         fh.SizeOfOptionalHeader==sizeof(header)&&header.Magic==IMAGE_NT_OPTIONAL_HDR64_MAGIC&&
         fh.NumberOfSections>=1&&fh.NumberOfSections<=32&&header.NumberOfRvaAndSizes>=IMAGE_NUMBEROF_DIRECTORY_ENTRIES&&
         !header.DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].VirtualAddress&&!header.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].VirtualAddress);
    std::vector<IMAGE_SECTION_HEADER> secs(fh.NumberOfSections);
    memcpy(secs.data(),range(off+sizeof(nt),secs.size()*sizeof(secs[0])),secs.size()*sizeof(secs[0]));
    auto at_rva=[&](DWORD rva,size_t len)->const unsigned char*{
        for(auto& sec:secs){if(rva<sec.VirtualAddress)continue;uint64_t d=uint64_t(rva)-sec.VirtualAddress;
            if(d<=sec.SizeOfRawData&&len<=uint64_t(sec.SizeOfRawData)-d)return range(uint64_t(sec.PointerToRawData)+d,len);}
        throw Refused{};
    };
    auto cfg=header.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];auto ic=header.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    constexpr size_t need_cfg=offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64,DependentLoadFlags)+sizeof(WORD);need(cfg.VirtualAddress&&cfg.Size>=need_cfg);
    IMAGE_LOAD_CONFIG_DIRECTORY64 config{};memcpy(&config,at_rva(cfg.VirtualAddress,need_cfg),need_cfg);
    need(config.Size>=need_cfg&&config.DependentLoadFlags==LOAD_LIBRARY_SEARCH_SYSTEM32);
    need(ic.VirtualAddress&&ic.Size>=sizeof(IMAGE_IMPORT_DESCRIPTOR)&&ic.Size<=16*sizeof(IMAGE_IMPORT_DESCRIPTOR));
    bool stopped=false,kernel=false;for(size_t i=0;i<ic.Size/sizeof(IMAGE_IMPORT_DESCRIPTOR);i++){
        IMAGE_IMPORT_DESCRIPTOR imp{};need(uint64_t(ic.VirtualAddress)+i*sizeof(imp)<=UINT32_MAX);
        memcpy(&imp,at_rva(DWORD(ic.VirtualAddress+i*sizeof(imp)),sizeof(imp)),sizeof(imp));
        if(!imp.Name){need(!imp.FirstThunk&&!imp.OriginalFirstThunk);stopped=true;break;}
        char name[32]{};bool terminated=false;for(size_t j=0;j<sizeof(name);j++){need(uint64_t(imp.Name)+j<=UINT32_MAX);
            auto ch=*at_rva(DWORD(imp.Name+j),1);if(!ch){terminated=true;break;}need(ch>=32&&ch<=126);name[j]=char(ch);}
        need(terminated);if(_stricmp(name,"kernel32.dll")==0)kernel=true;else need(_stricmp(name,"advapi32.dll")==0);
    }
    need(kernel&&stopped);
}
struct Attributes{
    std::vector<BYTE> bytes;PPROC_THREAD_ATTRIBUTE_LIST p=nullptr;
    Attributes(){SIZE_T n=0;need(!InitializeProcThreadAttributeList(nullptr,3,0,&n)&&GetLastError()==ERROR_INSUFFICIENT_BUFFER&&n&&n<=65536);
        bytes.resize(n);p=reinterpret_cast<PPROC_THREAD_ATTRIBUTE_LIST>(bytes.data());need(InitializeProcThreadAttributeList(p,3,0,&n)!=FALSE);}
    ~Attributes(){DeleteProcThreadAttributeList(p);}
    void add(DWORD_PTR key,void* value,SIZE_T length){need(UpdateProcThreadAttribute(p,0,key,value,length,nullptr,nullptr)!=FALSE);}
};
// Called before lease destruction even on timeout/proof failure. This private
// job has at most one member, assigned at creation. Never kill a process by PID.
struct ChildLifetime{
    H job,process,thread;
    ~ChildLifetime(){if(process.h&&WaitForSingleObject(process.h,0)!=WAIT_OBJECT_0){
        if(job.h){TerminateJobObject(job.h,79);job.reset();} // kill-on-last-close
        WaitForSingleObject(process.h,INFINITE); // don't drop leases while child may still use the image
    }}
};
// Fixture observation may impose an additional check; it never replaces the actual checks.
struct FixtureLaunchCheck {Stamp additional_expected{};unsigned verified=0,resumed=0;};
static Receipt inspect_under_lease(Lease lease,const Subject& subject,HANDLE trusted_target,FixtureLaunchCheck* probe=nullptr){
    need(valid(subject));no_thread_token();auto parent_identity=identity(GetCurrentProcess());
    auto file=single_image(lease);native_pe(file);auto guid_path=path_of(file,VOLUME_NAME_GUID),native_path=path_of(file,VOLUME_NAME_NT);
    auto full=path_of(file,VOLUME_NAME_DOS).substr(4);auto image_stamp=physical(file);
    // CreateProcessW refuses a volume GUID image name on the tested Windows. The
    // Win32 path is only a locator for this suspended synthetic process, never proof.
    std::wstring drive=full.substr(0,3);wchar_t vg[MAX_PATH]{};
    need(full.size()<MAX_PATH&&GetDriveTypeW(drive.c_str())==DRIVE_FIXED&&
        GetVolumeNameForVolumeMountPointW(drive.c_str(),vg,MAX_PATH)&&guid_path==std::wstring(vg)+full.substr(3));
    const auto win=sysfolder(true),sys=sysfolder(false);
    std::wstring env;for(const auto& v:{L"PATH="+sys,L"SystemRoot="+win,L"windir="+win}){env+=v;env.push_back(0);}env.push_back(0);
    ChildLifetime c;c.job.h=CreateJobObjectW(nullptr,nullptr);need(c.job.h);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION lim{};lim.BasicLimitInformation.ActiveProcessLimit=1;
    lim.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE|JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    need(SetInformationJobObject(c.job.h,JobObjectExtendedLimitInformation,&lim,sizeof(lim))!=FALSE);
    SECURITY_ATTRIBUTES inherit{sizeof(SECURITY_ATTRIBUTES),nullptr,TRUE};
    H in_r,in_w,out_r,out_w,view;
    need(CreatePipe(&in_r.h,&in_w.h,&inherit,4096)&&SetHandleInformation(in_w.h,HANDLE_FLAG_INHERIT,0));
    need(CreatePipe(&out_r.h,&out_w.h,&inherit,4096)&&SetHandleInformation(out_r.h,HANDLE_FLAG_INHERIT,0));
    need(DuplicateHandle(GetCurrentProcess(),trusted_target,GetCurrentProcess(),&view.h,target_rights,TRUE,0)!=FALSE);exact_access(view.h);
    HANDLE handles[]={in_r.h,out_w.h,view.h};Attributes a;
    a.add(PROC_THREAD_ATTRIBUTE_HANDLE_LIST,handles,sizeof(handles));a.add(PROC_THREAD_ATTRIBUTE_JOB_LIST,&c.job.h,sizeof(HANDLE));
    DWORD64 flags=PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_PREFER_SYSTEM32_ALWAYS_ON|
        PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON|PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON|
        PROCESS_CREATION_MITIGATION_POLICY_EXTENSION_POINT_DISABLE_ALWAYS_ON|PROCESS_CREATION_MITIGATION_POLICY_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON;
    a.add(PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,&flags,sizeof(flags));
    STARTUPINFOEXW si{};si.StartupInfo.cb=sizeof(si);si.StartupInfo.dwFlags=STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput=in_r.h;si.StartupInfo.hStdOutput=out_w.h;si.StartupInfo.hStdError=out_w.h;si.lpAttributeList=a.p;
    PROCESS_INFORMATION process{};std::wstring cmd=L"\""+full+L"\"";
    need(CreateProcessW(full.c_str(),cmd.data(),nullptr,nullptr,TRUE,EXTENDED_STARTUPINFO_PRESENT|CREATE_UNICODE_ENVIRONMENT|CREATE_NO_WINDOW|CREATE_SUSPENDED,
                        env.data(),sys.c_str(),&si.StartupInfo,&process)!=FALSE);
    c.process.h=process.hProcess;c.thread.h=process.hThread;in_r.reset();out_w.reset();
    BOOL member=FALSE;need(IsProcessInJob(c.process.h,c.job.h,&member)&&member&&same(parent_identity,identity(c.process.h)));
    wchar_t actual[32768]{};DWORD length=32768;need(QueryFullProcessImageNameW(c.process.h,PROCESS_NAME_NATIVE,actual,&length)&&length&&std::wstring(actual,length)==native_path);
    mitigations(c.process.h);
    // Reopen the kernel-reported NT image path (not the DOS locator) and compare
    // the NTFS identity under the same retained lease BEFORE running user code.
    // This is a namespace-bound observation, not the kernel's executable-section handle.
    auto reported=std::wstring(L"\\\\?\\GLOBALROOT")+std::wstring(actual,length);
    H observed(CreateFileW(reported.c_str(),FILE_READ_ATTRIBUTES|SYNCHRONIZE,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
                          FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    need(observed.h!=INVALID_HANDLE_VALUE&&path_of(observed.h,VOLUME_NAME_GUID)==guid_path&&
         path_of(observed.h,VOLUME_NAME_NT)==native_path&&exact(physical(observed.h),image_stamp));
    if(probe){++probe->verified;need(exact(physical(observed.h),probe->additional_expected));}
    need(ResumeThread(c.thread.h)==1);if(probe)++probe->resumed;
    Request req{request_tag,version,{},reinterpret_cast<uintptr_t>(view.h),subject};
    need(BCryptGenRandom(nullptr,req.nonce.data(),DWORD(req.nonce.size()),BCRYPT_USE_SYSTEM_PREFERRED_RNG)>=0&&nonzero(req.nonce));
    DWORD n=0;need(WriteFile(in_w.h,&req,sizeof(req),&n,nullptr)&&n==sizeof(req));in_w.reset();
    need(WaitForSingleObject(c.process.h,5000)==WAIT_OBJECT_0);DWORD ec=~DWORD(0);need(GetExitCodeProcess(c.process.h,&ec)&&ec==0);
    need(exact(physical(file),image_stamp)); // the original image handle still lives after this exact child exited
    DWORD available=0;need(PeekNamedPipe(out_r.h,nullptr,0,nullptr,&available,nullptr)&&available==sizeof(Receipt));
    Receipt r{};need(ReadFile(out_r.h,&r,sizeof(r),&n,nullptr)&&n==sizeof(r)&&r.tag==reply_tag&&r.ver==version&&r.nonce==req.nonce&&
        r.intent==subject.intent&&r.plan==subject.plan&&r.generation==subject.generation&&r.subject==subject.subject);
    need((r.status==matched&&exact(r.observed,subject.expected))||(r.status==stale&&exact(r.observed,Stamp{})));
    return r; // evidence only, never a one-use grant or permission to write
}

#else
// A release pin alone does not establish a production launcher or give authority.
// Keep this branch closed until an independently reviewed deployed launcher can
// attest the backing image itself and present the native confirmation/transport.
static Receipt inspect_protected_native(const Subject&,HANDLE){throw Refused{};}
#endif
} // namespace pi::w1e

#ifdef PI_W1E_CHILD
int wmain(int argc,wchar_t**){return argc==1?pi::w1e::child():64;}
#endif

