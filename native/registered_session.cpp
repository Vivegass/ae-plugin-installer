// W1i: an exact one-use authenticated local message, not a generic service.
// The production program intentionally refuses to start without independently installed trust.
#ifndef PI_W1I_FROZEN_FIXTURE_ALREADY_INCLUDED
#define wmain pi_w1d_unused_bootstrap_entry
#include "registered_transfer.cpp"
#undef wmain
#elif !defined(PI_W1H_FIXTURE) || !defined(PI_W1I_FIXTURE)
#error This include substitution is for the frozen fixture harness only
#endif
#if defined(PI_W1I_FIXTURE)!=defined(PI_W1H_FIXTURE)
#error Never mix production UAC verification and fixture authentication
#endif
#include <optional>
#include <limits>
#include <type_traits>
namespace pi::w1i{
namespace h=pi::w1h;namespace g=pi::w1g;using Id=h::Id;using Bytes=std::vector<BYTE>;
#ifdef PI_W1J_ARTIFACT_BUILD
constexpr DWORD wire=2;constexpr const wchar_t* endpoint_prefix=LR"(\\.\pipe\Pi.ArtifactBorders.v1.)";
#else
constexpr DWORD wire=1;constexpr const wchar_t* endpoint_prefix=LR"(\\.\pipe\Pi.RegisteredBorders.v1.)";
#endif
static Bytes info(HANDLE t,TOKEN_INFORMATION_CLASS k){DWORD n=0;require(!GetTokenInformation(t,k,nullptr,0,&n)&&GetLastError()==ERROR_INSUFFICIENT_BUFFER&&n&&n<=65536);
 Bytes b(n);DWORD actual=0;require(GetTokenInformation(t,k,b.data(),n,&actual)&&actual==n);return b;}
template<class T>static T scalar(HANDLE t,TOKEN_INFORMATION_CLASS k){T out{};DWORD actual=0;require(GetTokenInformation(t,k,&out,sizeof(out),&actual)&&actual==sizeof(out));return out;}
static std::wstring sid(PSID s){require(s&&IsValidSid(s));LPWSTR raw{};require(ConvertSidToStringSidW(s,&raw));struct Free{LPWSTR p;~Free(){LocalFree(p);}} free{raw};return raw;}
struct Identity{std::wstring user,logon;LUID auth;DWORD session,il;TOKEN_ELEVATION_TYPE elevation;bool elevated,interactive;};
static Identity identity(HANDLE t){
 auto user=info(t,TokenUser),groups=info(t,TokenGroups),label=info(t,TokenIntegrityLevel);
 auto* gs=(TOKEN_GROUPS*)groups.data();std::wstring logon;bool interactive=false;for(DWORD k=0;k<gs->GroupCount;k++){auto& x=gs->Groups[k];
 if((x.Attributes&SE_GROUP_LOGON_ID)==SE_GROUP_LOGON_ID){require(logon.empty());logon=sid(x.Sid);}
 if((x.Attributes&SE_GROUP_ENABLED)&&IsWellKnownSid(x.Sid,WinInteractiveSid))interactive=true;}
 PSID il=((TOKEN_MANDATORY_LABEL*)label.data())->Label.Sid;require(IsValidSid(il)&&*GetSidSubAuthorityCount(il)==1&&
 !logon.empty()&&!scalar<DWORD>(t,TokenIsAppContainer)&&!scalar<DWORD>(t,TokenUIAccess));
 auto st=scalar<TOKEN_STATISTICS>(t,TokenStatistics);return{sid(((TOKEN_USER*)user.data())->User.Sid),logon,st.AuthenticationId,
 scalar<DWORD>(t,TokenSessionId),*GetSidSubAuthority(il,0),scalar<TOKEN_ELEVATION_TYPE>(t,TokenElevationType),
 scalar<TOKEN_ELEVATION>(t,TokenElevation).TokenIsElevated!=0,interactive};}
static Handle token(HANDLE p){HANDLE t{};require(OpenProcessToken(p,TOKEN_QUERY,&t));return Handle(t);}
static bool same_logon(const Identity&a,const Identity&b){return a.user==b.user&&a.logon==b.logon&&a.session==b.session&&
 a.auth.HighPart==b.auth.HighPart&&a.auth.LowPart==b.auth.LowPart;}
static void regular(const Identity&i){require(i.interactive&&i.session>0&&!i.elevated&&i.il>=SECURITY_MANDATORY_MEDIUM_RID&&
 i.il<SECURITY_MANDATORY_HIGH_RID&&i.elevation!=TokenElevationTypeFull);}
static Identity expected_peer(){auto own=token(GetCurrentProcess());auto a=identity(own.h);
#ifdef PI_W1I_FIXTURE
 regular(a);return a; // actual unelevated host token; never fabricate a UAC pair
#else
 require(a.interactive&&a.session>0&&a.elevated&&a.il==SECURITY_MANDATORY_HIGH_RID&&a.elevation==TokenElevationTypeFull);
 Handle linked(scalar<TOKEN_LINKED_TOKEN>(own.h,TokenLinkedToken).LinkedToken);require(linked.valid());
 auto companion=identity(linked.h);regular(companion);require(companion.elevation==TokenElevationTypeLimited&&a.user==companion.user&&a.session==companion.session);
 return companion; // AuthenticationIds of the elevated and filtered tokens need not be identical!
#endif
}
static void peer_facts(const Identity&expected,const Identity&got){regular(got);require(same_logon(expected,got)&&got.elevation==expected.elevation&&got.il==expected.il);}
struct Deadline{ULONGLONG until;explicit Deadline(DWORD ms):until(GetTickCount64()+ms){}DWORD left()const{auto now=GetTickCount64();require(now<until);return DWORD(until-now);}};
struct Io{OVERLAPPED o{};Handle ev;Io():ev(CreateEventW(nullptr,TRUE,FALSE,nullptr)){require(ev.valid());o.hEvent=ev.h;}};
static DWORD completed(HANDLE pipe,Io&op,BOOL immediate,DWORD error,const Deadline&d){if(!immediate){require(error==ERROR_IO_PENDING);
 DWORD ms=0;auto now=GetTickCount64();if(now<d.until)ms=DWORD(d.until-now);
 if(WaitForSingleObject(op.ev.h,ms)!=WAIT_OBJECT_0){CancelIoEx(pipe,&op.o);DWORD discarded=0;(void)GetOverlappedResult(pipe,&op.o,&discarded,TRUE);throw Denied{};}}
 DWORD got=0;require(GetOverlappedResult(pipe,&op.o,&got,FALSE));(void)d.left();return got;}
template<class T>static void message(HANDLE p,T&v,bool send,const Deadline&d){static_assert(std::is_trivially_copyable_v<T>&&sizeof(T)<=1024);Io op;
 BOOL ok=send?WriteFile(p,&v,sizeof(v),nullptr,&op.o):ReadFile(p,&v,sizeof(v),nullptr,&op.o);auto e=ok?0:GetLastError();require(completed(p,op,ok,e,d)==sizeof(v));}
static std::wstring address(const Id&r){return endpoint_prefix+h::hexid(r);}
static Handle endpoint(const Id&r,const Identity&i){
 // Server owns first instance. Grant this logon data/attribute/synchronize, not CREATE_PIPE_INSTANCE.
 auto sd=L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100183;;;"+i.logon+L")S:(ML;;NW;;;ME)";
 PSECURITY_DESCRIPTOR raw{};require(ConvertStringSecurityDescriptorToSecurityDescriptorW(sd.c_str(),SDDL_REVISION_1,&raw,nullptr));
 struct Free{void*p;~Free(){LocalFree(p);}} free{raw};SECURITY_ATTRIBUTES sa{sizeof(sa),raw,FALSE};
 Handle p(CreateNamedPipeW(address(r).c_str(),PIPE_ACCESS_DUPLEX|FILE_FLAG_FIRST_PIPE_INSTANCE|FILE_FLAG_OVERLAPPED,
 PIPE_TYPE_MESSAGE|PIPE_READMODE_MESSAGE|PIPE_WAIT|PIPE_REJECT_REMOTE_CLIENTS,1,4096,4096,3000,&sa));require(p.valid());return p;}
static void connect(HANDLE p,const Deadline&d){Io op;BOOL ok=ConnectNamedPipe(p,&op.o);auto e=ok?0:GetLastError();if(!ok&&e==ERROR_PIPE_CONNECTED)return;(void)completed(p,op,ok,e,d);}
static void kernel_peer(HANDLE p,HANDLE live_process,const Identity&expected){
 DWORD pid=0,sess=0;require(GetNamedPipeClientProcessId(p,&pid)&&pid&&pid==GetProcessId(live_process)&&
 WaitForSingleObject(live_process,0)==WAIT_TIMEOUT&&GetNamedPipeClientSessionId(p,&sess)&&sess==expected.session);
 auto process_token=token(live_process);auto before=identity(process_token.h);peer_facts(expected,before);
 require(ImpersonateNamedPipeClient(p));struct Undo{bool armed=true;~Undo(){if(armed&&!RevertToSelf())RaiseFailFastException(nullptr,nullptr,0);}} undo;
 HANDLE raw{};require(OpenThreadToken(GetCurrentThread(),TOKEN_QUERY,TRUE,&raw));Handle actual(raw);
 auto level=scalar<SECURITY_IMPERSONATION_LEVEL>(raw,TokenImpersonationLevel);require(level==SecurityIdentification);
 auto from_message=identity(raw);require(RevertToSelf());undo.armed=false;peer_facts(expected,from_message);
 require(WaitForSingleObject(live_process,0)==WAIT_TIMEOUT);
}
static void still_connected(HANDLE pipe,HANDLE process,const Identity&i){DWORD count=0;require(PeekNamedPipe(pipe,nullptr,0,nullptr,&count,nullptr)&&count==0);kernel_peer(pipe,process,i);}
#pragma pack(push,1)
struct Hello{DWORD version;Id route,challenge;};
struct Request{DWORD version,slot;h::Dir direction;Id route,challenge,quarantine;h::Stamp stale;};
struct Status{DWORD version,code;Id challenge,quarantine;};
#pragma pack(pop)
static_assert(sizeof(Request)<512&&std::is_trivially_copyable_v<Request>);
static bool valid_stamp(const h::Stamp&s){if(!s.parent.volume||s.parent.volume!=s.file.volume||!h::nz(s.parent.file)||!h::nz(s.file.file)||
 s.parent.file==s.file.file||s.size==0||s.size>128ULL*1024*1024)return false;
 return std::all_of(s.digest.begin(),s.digest.end(),[](char c){return(c>='0'&&c<='9')||(c>='a'&&c<='f');});}
static bool well_formed(const Request&q,const Hello&hello){return q.version==wire&&q.slot==h::policy_slot&&q.route==hello.route&&q.challenge==hello.challenge&&
 ((q.direction==h::Dir::put&&!h::nz(q.quarantine)&&valid_stamp(q.stale))||(q.direction==h::Dir::back&&h::nz(q.quarantine)&&h::eq(q.stale,h::Stamp{})));}
class SingleSession{
 Request input_{};bool spent_=true;Id applied_{};
 SingleSession(const Request&r):input_(r),spent_(false){}
public:
 SingleSession(const SingleSession&)=delete;SingleSession&operator=(const SingleSession&)=delete;SingleSession(SingleSession&&)=delete;
 static SingleSession receive(HANDLE p,HANDLE process,const Identity&i,const Id&r,const Deadline&d){
  Hello hi{wire,r,h::fresh()};message(p,hi,true,d);Request req{};message(p,req,false,d);kernel_peer(p,process,i);
  require(well_formed(req,hi));return SingleSession(req);}
 template<class Fn>Id take(Fn fn){require(!spent_);spent_=true;applied_=fn(input_);return applied_;} // consume BEFORE validation, consent or disk operations
 bool deliver(HANDLE pipe)const{require(spent_&&h::nz(applied_));try{Status ack{wire,1,input_.challenge,applied_};message(pipe,ack,true,Deadline(5000));return true;}catch(const Denied&){return false;}} // lost receipt delivery never undoes or repeats the action
};
template<class Resolve,class Parent,class Confirm>static Id execute(SingleSession&s,h::Vault&v,Resolve resolve,Parent parent,Confirm consent){
 return s.take([&](const Request&r)->Id{if(r.direction==h::Dir::back){h::restore(v,r.quarantine,parent,consent);return r.quarantine;}
  const auto&t=r.stale;g::Ticket veto{r.slot,{t.parent,t.file,t.size,t.created,t.written,t.attrs,std::string(t.digest.data(),64)}};
  auto cap=resolve(veto);return h::quarantine(v,cap,consent);});
}
// Client must hold the actual service process object supplied by its trusted launcher,
// not look up a PID advertised by the pipe. Pin both peers through the entire exchange.
static Handle dial(const Id&r,HANDLE launched,const Deadline&d){require(GetProcessId(launched)!=0);
 auto addr=address(r);Handle p;while(!p.valid()){require(WaitForSingleObject(launched,0)==WAIT_TIMEOUT);(void)d.left();
 p=Handle(CreateFileW(addr.c_str(),FILE_READ_DATA|FILE_WRITE_DATA|FILE_READ_ATTRIBUTES|FILE_WRITE_ATTRIBUTES|SYNCHRONIZE,0,nullptr,OPEN_EXISTING,
 FILE_FLAG_OVERLAPPED|SECURITY_SQOS_PRESENT|SECURITY_IDENTIFICATION,nullptr));if(!p.valid()){auto e=GetLastError();require(e==ERROR_PIPE_BUSY||e==ERROR_FILE_NOT_FOUND);Sleep(15);}}
 DWORD pid=0;require(GetNamedPipeServerProcessId(p.h,&pid)&&pid==GetProcessId(launched)&&WaitForSingleObject(launched,0)==WAIT_TIMEOUT);
 DWORD mode=PIPE_READMODE_MESSAGE;require(SetNamedPipeHandleState(p.h,&mode,nullptr,nullptr));return p;}
template<class Form>static Status request(HANDLE pipe,const Id&route,Form form){
 Deadline d(30000);Hello hello{};message(pipe,hello,false,d);require(hello.version==wire&&hello.route==route&&h::nz(hello.challenge));
 Request payload=form(hello);require(well_formed(payload,hello));message(pipe,payload,true,d);
 Status out{};message(pipe,out,false,Deadline(160000));require(out.version==wire&&out.code==1&&out.challenge==hello.challenge&&h::nz(out.quarantine)&&
 (payload.direction!=h::Dir::back||out.quarantine==payload.quarantine));return out; // on timeout consult journal; never blindly retry
}
#ifndef PI_W1I_FIXTURE
// Compile-only sealed integration. The independent provisioner owns this record (including vault
// file IDs); NEVER derive it from request text, argv, adjacent INI, user DB or observed bytes.
struct Installation{const char* broker_sha;const char* client_sha;h::Enroll vault;};
struct Images{Lease keep;HANDLE broker{},client{};};
static Images installation(const Installation&a){const Entry exact[]={{L"pi-broker.exe",a.broker_sha},{L"pi-client.exe",a.client_sha}};
 auto tree=hold_release(exact,2);Images pair{std::move(tree)};for(const auto& f:pair.keep.handles){FILE_STANDARD_INFO st{};require(GetFileInformationByHandleEx(f.h,FileStandardInfo,&st,sizeof(st)));
 if(st.Directory)continue;auto p=g::dos(f.h);auto name=p.substr(p.find_last_of(L'\\')+1);if(name==L"pi-broker.exe"){require(!pair.broker);pair.broker=f.h;}
 else if(name==L"pi-client.exe"){require(!pair.client);pair.client=f.h;}else throw Denied{};}
 require(pair.broker&&pair.client&&!g::same(g::identity(pair.broker,false),g::identity(pair.client,false)));return pair;}
static void match_process(HANDLE process,HANDLE locked){wchar_t out[32768]{};DWORD n=32768;require(QueryFullProcessImageNameW(process,0,out,&n)&&n>3&&n<32768);
 auto path=std::wstring(out,n);require(path==g::dos(locked));Handle second(CreateFileW(path.c_str(),FILE_READ_ATTRIBUTES|SYNCHRONIZE,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
 FILE_FLAG_OPEN_REPARSE_POINT,nullptr));require(second.valid()&&g::same(g::identity(second.h,false),g::identity(locked,false)));}
struct Launched{Images lease;Id route;Handle process;};
// Intentionally disconnected from the executable's default entry. Exact two tokens; no action,
// file path, switches, arbitrary verb or binary can come from the request.
static Launched launch_pinned(const Installation&independent){auto allowed=installation(independent);match_process(GetCurrentProcess(),allowed.client);
 auto self=token(GetCurrentProcess());regular(identity(self.h));auto route=h::fresh();auto exe=g::dos(allowed.broker);
 auto parameters=L"--one "+h::hexid(route)+L" "+std::to_wstring(GetCurrentProcessId());wchar_t sys[MAX_PATH]{};auto n=GetSystemDirectoryW(sys,MAX_PATH);require(n&&n<MAX_PATH);
 SHELLEXECUTEINFOW x{sizeof(x)};x.fMask=SEE_MASK_NOCLOSEPROCESS|SEE_MASK_NOASYNC|SEE_MASK_FLAG_NO_UI;x.lpVerb=L"runas";x.lpFile=exe.c_str();
 x.lpParameters=parameters.c_str();x.lpDirectory=sys;x.nShow=SW_SHOWNORMAL;require(ShellExecuteExW(&x)&&x.hProcess);Handle launched(x.hProcess);
 match_process(launched.h,allowed.broker);return{std::move(allowed),route,std::move(launched)};}
static void desktop(){USEROBJECTFLAGS flags{};DWORD got=0;require(GetUserObjectInformationW(GetProcessWindowStation(),UOI_FLAGS,&flags,sizeof(flags),&got)&&
 got==sizeof(flags)&&(flags.dwFlags&WSF_VISIBLE));wchar_t name[128]{};require(GetUserObjectInformationW(GetThreadDesktop(GetCurrentThreadId()),UOI_NAME,name,sizeof(name),&got)&&
 got<=sizeof(name)&&got>=sizeof(wchar_t)&&!wcscmp(name,L"Default"));}
static h::Reply exact_dialog(const h::Prompt&p){desktop();std::wstring digest;for(auto c:p.plan.original.digest)digest+=wchar_t(c);
 auto heading=p.plan.direction==h::Dir::put?L"Отправить Borders.aex в карантин?":L"Вернуть Borders.aex на прежнее место?";
 #ifdef PI_W1J_ARTIFACT_BUILD
 const wchar_t* origin=pi::artifact_leaf::impact;
#else
 const wchar_t* origin=L"Регистрация этого файла проверена через Windows Installer. Остальной пакет останется на месте.";
#endif
 auto text=std::wstring(heading)+L"\n\n"+p.path+L"\n\n"+p.impact+L"\n\n"+origin+L"\nРазмер: "+
 std::to_wstring(p.plan.original.size)+L" байт\nID файла: "+h::hexid(p.plan.original.file.file)+L"\nSHA-256: "+digest+L"\nЗапрос: "+h::hexid(p.plan.nonce);
 int choice=MessageBoxW(nullptr,text.c_str(),L"Pi · Подтвердите действие с файлом",MB_YESNO|MB_DEFBUTTON2|MB_ICONWARNING|MB_SETFOREGROUND);
 return{choice==IDYES,p.plan.nonce,p.key};}
#ifndef PI_W1J_ARTIFACT_BUILD
static Id serve_installed(const Installation&independent,const Id&route,DWORD caller){desktop();auto expected=expected_peer();
 auto images=installation(independent);match_process(GetCurrentProcess(),images.broker);
 Handle medium(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,caller));require(medium.valid());match_process(medium.h,images.client);
 auto pt=token(medium.h);peer_facts(expected,identity(pt.h));auto pipe=endpoint(route,expected);Deadline d(30000);connect(pipe.h,d);
 auto session=SingleSession::receive(pipe.h,medium.h,expected,route,d);h::Vault v(h::programdata_vault(),independent.vault,ProtectedACL{});
 auto guarded_dialog=[&](const h::Prompt&p){still_connected(pipe.h,medium.h,expected);auto reply=exact_dialog(p);still_connected(pipe.h,medium.h,expected);return reply;};
 auto applied=execute(session,v,[](const g::Ticket&t){return g::reacquire_registered(t);},[](const h::Record&r){auto p=g::trusted_profile(g::borders_slot);
 require(p);return h::restore_parent(g::known_program_files(),*p,g::msi_witness(*p),r,ProtectedACL{});},guarded_dialog);(void)session.deliver(pipe.h);return applied;}
#endif
#endif
} // namespace pi::w1i
#if !defined(PI_W1I_FIXTURE) && !defined(PI_W1J_ARTIFACT_BUILD)
int wmain(int,wchar_t**){ // no installer-issued enrollment or verified live profile exists yet
 if(!pi::system32_imports_flag()||!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32))return 78;
 fputs("Unavailable: independent installation, release enrollment and UAC QA are not provisioned.\n",stderr);return 78;}
#endif