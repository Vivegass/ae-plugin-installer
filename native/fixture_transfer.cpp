// W1f: synthetic, non-elevated native fixture only. No CLI, service, production grants,
// user paths, registry, deletion, replacement, elevation, or release build.
// Single retained NTFS object and directory handles. PI07 win_targets.py::_Windows.rename_no_replace.
#if !defined(PI_W1F_SYNTHETIC) || !defined(_WIN64) || defined(_DLL) || defined(PI_W1F_RELEASE)
#error W1f is unavailable outside an x64 statically linked synthetic fixture.
#endif
#define NOMINMAX
#include <windows.h>
#include <winternl.h>
#include <bcrypt.h>
#include <array>
#include <map>
#include <set>
#include <vector>
#include <string>
#include <cstddef>
#include <cstdint>
#include <cstring>
#pragma comment(lib,"bcrypt.lib")
#pragma comment(lib,"advapi32.lib")
namespace pi::w1f {
struct Denied{}; struct Conflict{}; struct Review{};
static void require(bool v){if(!v)throw Denied{};}
struct Hold{
 HANDLE h=nullptr;explicit Hold(HANDLE p=nullptr):h(p){}
 Hold(const Hold&)=delete;Hold&operator=(const Hold&)=delete;
 Hold(Hold&& other) noexcept:h(other.h){other.h=nullptr;}
 ~Hold(){if(h&&h!=INVALID_HANDLE_VALUE)CloseHandle(h);}
};
using Id=std::array<BYTE,16>;using Digest=std::array<BYTE,32>;
static bool nonzero(const Id& a){for(auto x:a)if(x)return true;return false;}
static Id nonce(){Id id{};require(BCryptGenRandom(nullptr,id.data(),DWORD(id.size()),BCRYPT_USE_SYSTEM_PREFERRED_RNG)==0&&nonzero(id));return id;}
static void unelevated(){
 HANDLE raw{};require(OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&raw)!=FALSE);Hold token(raw);TOKEN_ELEVATION high{};DWORD count=0,sess=0;
 require(GetTokenInformation(raw,TokenElevation,&high,sizeof(high),&count)&&!high.TokenIsElevated&&count==sizeof(high));
 require(GetTokenInformation(raw,TokenSessionId,&sess,sizeof(sess),&count)&&sess);
 HANDLE t{};if(OpenThreadToken(GetCurrentThread(),TOKEN_QUERY,TRUE,&t)){CloseHandle(t);throw Denied{};}require(GetLastError()==ERROR_NO_TOKEN);
}
static std::wstring name(const Id& stem){require(nonzero(stem));std::wstring n;for(auto b:stem){n+=L"0123456789abcdef"[b>>4];n+=L"0123456789abcdef"[b&15];}return n+L".aex";}
#pragma pack(push,1)
struct Key{uint64_t volume;Id file;};
struct Stamp{Key key;uint64_t size;int64_t created,written;DWORD attributes;Digest hash;};
enum Direction:DWORD{quarantine=1,restore=2};enum Phase:DWORD{prepared=1,verified=2,refused=3};
struct Body{DWORD version,direction;Id grant,predecessor,leaf;Key srcdir,dstdir,backupdir;Stamp subject,backup;Key fixture_root,journal;};
struct Record{DWORD tag,state;Body body;Digest prior,digest;};
#pragma pack(pop)
template<class T>static bool eq(const T&a,const T&b){return std::memcmp(&a,&b,sizeof(T))==0;}
static void seek(HANDLE h,LONGLONG pos){LARGE_INTEGER p{};p.QuadPart=pos;require(SetFilePointerEx(h,p,nullptr,FILE_BEGIN)!=FALSE);}
static uint64_t size(HANDLE h){LARGE_INTEGER n{};require(GetFileSizeEx(h,&n)&&n.QuadPart>=0);return static_cast<uint64_t>(n.QuadPart);}
static Digest hash(const BYTE* ptr,size_t n){
 require(n<=1024*1024);BCRYPT_ALG_HANDLE alg{};require(BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,nullptr,0)==0);
 struct Clean{BCRYPT_ALG_HANDLE h;~Clean(){BCryptCloseAlgorithmProvider(h,0);}} close{alg};Digest out{};
 BYTE empty=0;require(BCryptHash(alg,nullptr,0,n?const_cast<BYTE*>(ptr):&empty,ULONG(n),out.data(),ULONG(out.size()))==0);return out;
}
static Key fingerprint(HANDLE h,bool directory){
 require(h&&h!=INVALID_HANDLE_VALUE&&GetFileType(h)==FILE_TYPE_DISK);
 FILE_ID_INFO id{};FILE_ATTRIBUTE_TAG_INFO att{};FILE_STANDARD_INFO st{};WCHAR fs[32]{};
 require(GetVolumeInformationByHandleW(h,nullptr,0,nullptr,nullptr,nullptr,fs,32)&&wcscmp(fs,L"NTFS")==0&&
 GetFileInformationByHandleEx(h,FileIdInfo,&id,sizeof(id))&&GetFileInformationByHandleEx(h,FileAttributeTagInfo,&att,sizeof(att))&&
 GetFileInformationByHandleEx(h,FileStandardInfo,&st,sizeof(st))&&bool(st.Directory)==directory&&!st.DeletePending&&
 (directory||st.NumberOfLinks==1)&&!(att.FileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_OFFLINE|FILE_ATTRIBUTE_ENCRYPTED)));
 Key k{id.VolumeSerialNumber,{}};memcpy(k.file.data(),id.FileId.Identifier,16);require(k.volume&&nonzero(k.file));return k;
}
static void single_stream(HANDLE h){
 alignas(FILE_STREAM_INFO) BYTE raw[512]{};require(GetFileInformationByHandleEx(h,FileStreamInfo,raw,sizeof(raw))!=FALSE);
 auto* info=reinterpret_cast<FILE_STREAM_INFO*>(raw);constexpr wchar_t base[]=L"::$DATA";
 require(!info->NextEntryOffset&&info->StreamNameLength==sizeof(base)-sizeof(wchar_t)&&!memcmp(info->StreamName,base,sizeof(base)-sizeof(wchar_t)));
}
static Stamp snapshot(HANDLE h){
 auto k=fingerprint(h,false);single_stream(h);auto len=size(h);require(len<=1024*1024);FILE_BASIC_INFO b{},c{};
 require(GetFileInformationByHandleEx(h,FileBasicInfo,&b,sizeof(b))!=FALSE);std::vector<BYTE> bytes(static_cast<size_t>(len));seek(h,0);DWORD got=0;
 if(len)require(ReadFile(h,bytes.data(),DWORD(len),&got,nullptr)&&got==len);
 require(size(h)==len&&GetFileInformationByHandleEx(h,FileBasicInfo,&c,sizeof(c))&&eq(k,fingerprint(h,false))&&
 b.CreationTime.QuadPart==c.CreationTime.QuadPart&&b.LastWriteTime.QuadPart==c.LastWriteTime.QuadPart&&b.FileAttributes==c.FileAttributes);
 return Stamp{k,len,b.CreationTime.QuadPart,b.LastWriteTime.QuadPart,b.FileAttributes,hash(bytes.data(),bytes.size())};
}
static Hold open_leaf(HANDLE dir,const Id& leaf){
 auto n=name(leaf);UNICODE_STRING u{};u.Length=u.MaximumLength=USHORT(n.size()*sizeof(wchar_t));u.Buffer=n.data();
 OBJECT_ATTRIBUTES oa{};InitializeObjectAttributes(&oa,&u,0,dir,nullptr);IO_STATUS_BLOCK io{};HANDLE out{};
 auto f=reinterpret_cast<decltype(&NtCreateFile)>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtCreateFile"));require(f!=nullptr);
 auto status=f(&out,FILE_READ_DATA|FILE_READ_ATTRIBUTES|SYNCHRONIZE,&oa,&io,nullptr,0,FILE_SHARE_READ|FILE_SHARE_DELETE,FILE_OPEN,
 FILE_OPEN_REPARSE_POINT|FILE_SYNCHRONOUS_IO_NONALERT|FILE_NON_DIRECTORY_FILE,nullptr,0);
 require(status==0&&out);return Hold(out);
}
static void move_exact(HANDLE subject,HANDLE parent,const Id& leaf){
 // Same x64 layout as FILE_RENAME_INFORMATION: FALSE (no replace), target HANDLE, UTF-16 bytes. No path fallback.
 struct Rename{DWORD flags;HANDLE parent;DWORD bytes;WCHAR text[36];};
 static_assert(offsetof(Rename,parent)==8&&offsetof(Rename,bytes)==16&&offsetof(Rename,text)==20);
 auto nm=name(leaf);require(nm.size()==36);Rename r{};r.parent=parent;r.bytes=72;memcpy(r.text,nm.data(),r.bytes);
 IO_STATUS_BLOCK io{};using Fn=NTSTATUS(NTAPI*)(HANDLE,PIO_STATUS_BLOCK,PVOID,ULONG,FILE_INFORMATION_CLASS);
 auto f=reinterpret_cast<Fn>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtSetInformationFile"));require(f);
 auto st=f(subject,&io,&r,ULONG(offsetof(Rename,text)+r.bytes),static_cast<FILE_INFORMATION_CLASS>(10));
 if(ULONG(st)==0xc0000035||ULONG(st)==0xc0000043)throw Conflict{};
 require(st==0&&io.Status==0);
}
// Only the fixture allocator supplies a freshly created root. Mint the ledger with
// FILE_CREATE and retain an independent metadata witness; never adopt a preexisting file.
struct Lanes{HANDLE source_parent,dest_parent,backup_parent,subject,backup;};
static Hold dup(HANDLE src){HANDLE out{};require(DuplicateHandle(GetCurrentProcess(),src,GetCurrentProcess(),&out,0,FALSE,DUPLICATE_SAME_ACCESS));return Hold(out);}
enum class Slot{source,quarantine,backup,ledger};
static Hold scope_entry(HANDLE root,Slot slot,bool mint=false,bool writer=false){
 const wchar_t* n=slot==Slot::source?L"source":slot==Slot::quarantine?L"quarantine":slot==Slot::backup?L"backup":L"fixture.journal";
 const bool directory=slot!=Slot::ledger;require((!mint&&!writer)||(!directory&&!(mint&&writer)));UNICODE_STRING u{};u.Length=u.MaximumLength=USHORT(wcslen(n)*sizeof(wchar_t));u.Buffer=const_cast<PWSTR>(n);
 OBJECT_ATTRIBUTES oa{};InitializeObjectAttributes(&oa,&u,0,root,nullptr);IO_STATUS_BLOCK io{};HANDLE out{};
 auto f=reinterpret_cast<decltype(&NtCreateFile)>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtCreateFile"));require(f);
 DWORD rights=FILE_READ_ATTRIBUTES|SYNCHRONIZE|(directory?FILE_LIST_DIRECTORY:0)|((mint||writer)?(FILE_READ_DATA|FILE_WRITE_DATA):0);
 const ULONG opts=FILE_OPEN_REPARSE_POINT|FILE_SYNCHRONOUS_IO_NONALERT|(writer?FILE_WRITE_THROUGH:0)|(directory?FILE_DIRECTORY_FILE:FILE_NON_DIRECTORY_FILE);
 auto st=f(&out,rights,&oa,&io,nullptr,FILE_ATTRIBUTE_NORMAL,writer?FILE_SHARE_READ:(FILE_SHARE_READ|FILE_SHARE_WRITE),mint?FILE_CREATE:FILE_OPEN,opts,nullptr,0);
 require(st==0&&out&&(!mint||io.Information==2));return Hold(out); // FILE_CREATED
}
class Scope{
 Hold root_,src_,dst_,bak_,witness_; Key root_id_,src_id_,dst_id_,bak_id_,journal_id_;
 std::set<Id> attempted_; // pre-I/O refusals are burned in this fixture scope, not persisted on an unvalidated ledger
 static Hold issue_witness(HANDLE root){auto created=scope_entry(root,Slot::ledger,true);auto issued=fingerprint(created.h,false);
  auto witness=scope_entry(root,Slot::ledger);require(eq(fingerprint(witness.h,false),issued));return witness;}
public:
 explicit Scope(HANDLE fresh_root):root_(dup(fresh_root)),src_(scope_entry(root_.h,Slot::source)),dst_(scope_entry(root_.h,Slot::quarantine)),
  bak_(scope_entry(root_.h,Slot::backup)),witness_(issue_witness(root_.h)),root_id_(fingerprint(root_.h,true)),src_id_(fingerprint(src_.h,true)),
  dst_id_(fingerprint(dst_.h,true)),bak_id_(fingerprint(bak_.h,true)),journal_id_(fingerprint(witness_.h,false)){
  require(root_id_.volume==src_id_.volume&&root_id_.volume==dst_id_.volume&&root_id_.volume==bak_id_.volume&&root_id_.volume==journal_id_.volume);
  std::set<Id> keys{root_id_.file,src_id_.file,dst_id_.file,bak_id_.file,journal_id_.file};require(keys.size()==5);
 }
 const Key& root_key()const{return root_id_;}const Key& log_key()const{return journal_id_;}
 void burn(const Id& id){require(nonzero(id)&&attempted_.size()<1024&&attempted_.insert(id).second);}
private:
 friend class Journal;
 // Fixed leaf is an internal literal, with no colon. NtCreateFile is relative to the retained
 // root. Neither an alternate stream name nor an external file handle can become a ledger.
 Hold open_writer()const{auto out=scope_entry(root_.h,Slot::ledger,false,true);ledger(out.h);return out;}
 void ledger(HANDLE h)const{
  require(eq(fingerprint(h,false),journal_id_)&&eq(fingerprint(root_.h,true),root_id_)&&eq(fingerprint(witness_.h,false),journal_id_));
  auto anchored=scope_entry(root_.h,Slot::ledger);require(eq(fingerprint(anchored.h,false),journal_id_));
  single_stream(h);single_stream(anchored.h);
 }
public:
 bool valid_envelope(const Body& b)const{
  return eq(b.fixture_root,root_id_)&&eq(b.journal,journal_id_)&&eq(b.backupdir,bak_id_)&&
   ((b.direction==quarantine&&eq(b.srcdir,src_id_)&&eq(b.dstdir,dst_id_))||(b.direction==restore&&eq(b.srcdir,dst_id_)&&eq(b.dstdir,src_id_)))&&
   b.subject.key.volume==root_id_.volume&&b.backup.key.volume==root_id_.volume&&!eq(b.subject.key,b.backup.key)&&
   !eq(b.subject.key,journal_id_)&&!eq(b.backup.key,journal_id_);
 }
 void roles(const Body& b,const Lanes& lane)const{
  require(valid_envelope(b)&&eq(fingerprint(lane.source_parent,true),b.srcdir)&&eq(fingerprint(lane.dest_parent,true),b.dstdir)&&
   eq(fingerprint(lane.backup_parent,true),b.backupdir)&&eq(fingerprint(lane.subject,false),b.subject.key)&&eq(fingerprint(lane.backup,false),b.backup.key));
  auto src=scope_entry(root_.h,b.direction==quarantine?Slot::source:Slot::quarantine);
  auto dst=scope_entry(root_.h,b.direction==quarantine?Slot::quarantine:Slot::source);
  auto backup=scope_entry(root_.h,Slot::backup);
  require(eq(fingerprint(src.h,true),b.srcdir)&&eq(fingerprint(dst.h,true),b.dstdir)&&eq(fingerprint(backup.h,true),b.backupdir));
  auto linked=open_leaf(src.h,b.leaf);auto baseline=open_leaf(backup.h,b.leaf);
  require(eq(fingerprint(linked.h,false),b.subject.key)&&eq(fingerprint(baseline.h,false),b.backup.key));
 }
};
class Journal;struct LogState;
static LogState load(const Journal&);static void append(Journal&,Phase,const Body&);
class Journal{
 Scope& scope_;Hold h_;
 friend LogState load(const Journal&);friend void append(Journal&,Phase,const Body&);
 HANDLE checked_handle()const{scope_.ledger(h_.h);return h_.h;}
public:
 bool uncertain=false;
 explicit Journal(Scope& s):scope_(s),h_(s.open_writer()){}
 void validate()const{scope_.ledger(h_.h);}
 Scope& scope()const{return scope_;}
};
struct LogState{std::map<Id,Record> last;Digest tail{};Id pending{};size_t rows=0;};
static LogState load(const Journal& j){
 HANDLE journal=j.checked_handle();
 fingerprint(journal,false);auto n=size(journal);if(n%sizeof(Record)||n/sizeof(Record)>256)throw Review{};
 LogState l;seek(journal,0);
 for(size_t i=0;i<n/sizeof(Record);i++){Record r{};DWORD read=0;require(ReadFile(journal,&r,sizeof(r),&read,nullptr)&&read==sizeof(r));
  if(r.tag!=0x46314950||r.body.version!=2||!j.scope().valid_envelope(r.body)||!nonzero(r.body.grant)||!eq(l.tail,r.prior)||!eq(r.digest,hash(reinterpret_cast<const BYTE*>(&r),offsetof(Record,digest))))throw Review{};
  if(r.state==prepared){if(nonzero(l.pending)||l.last.count(r.body.grant))throw Review{};l.pending=r.body.grant;}
  else{auto it=l.last.find(r.body.grant);if((r.state!=verified&&r.state!=refused)||l.pending!=r.body.grant||it==l.last.end()||it->second.state!=prepared||!eq(it->second.body,r.body))throw Review{};l.pending={};}
  l.last[r.body.grant]=r;l.tail=r.digest;++l.rows;
 }return l;
}
static void append(Journal& j,Phase p,const Body& body){
 require(!j.uncertain&&body.version==2&&j.scope().valid_envelope(body));auto h=j.checked_handle();auto l=load(j);require(l.rows<256);
 if(p==prepared)require(!nonzero(l.pending)&&!l.last.count(body.grant)&&l.rows<=254);
 else require(l.pending==body.grant&&eq(l.last.at(body.grant).body,body));
 Record r{0x46314950,p,body,l.tail,{}};r.digest=hash(reinterpret_cast<const BYTE*>(&r),offsetof(Record,digest));j.uncertain=true;
 seek(h,LONGLONG(l.rows*sizeof(Record)));DWORD sent=0;require(WriteFile(h,&r,sizeof(r),&sent,nullptr)&&sent==sizeof(r)&&FlushFileBuffers(h));
 auto after=load(j);require(after.rows==l.rows+1&&eq(after.tail,r.digest));j.uncertain=false;
}
struct Plan{Body body;bool spent=false;explicit Plan(Body b):body(b){};Plan(const Plan&)=delete;Plan&operator=(const Plan&)=delete;};
static void check_restore(const Body& b,const LogState& db){
 if(b.direction==quarantine){require(!nonzero(b.predecessor));return;}
 require(b.direction==restore&&nonzero(b.predecessor));auto it=db.last.find(b.predecessor);require(it!=db.last.end());
 const auto& q=it->second;require(q.state==verified&&q.body.direction==quarantine&&q.body.leaf==b.leaf&&eq(q.body.subject,b.subject)&&eq(q.body.backup,b.backup)&&
 eq(q.body.srcdir,b.dstdir)&&eq(q.body.dstdir,b.srcdir)&&eq(q.body.backupdir,b.backupdir));
 for(auto& kv:db.last)require(kv.second.state!=verified||kv.second.body.direction!=restore||kv.second.body.predecessor!=b.predecessor);
}
// "confirmation" is a fixture-only one-use body, not a UAC or user consent token.
struct Approval{Body body;bool spent=false;explicit Approval(const Plan& p):body(p.body){};Approval(const Approval&)=delete;};
static void perform(Plan& plan,Approval& confirm,const Lanes& lane,Journal& journal,bool force_post_move_review=false){
 unelevated();require(!plan.spent&&!confirm.spent&&!journal.uncertain);plan.spent=confirm.spent=true;const auto b=plan.body;
 require(b.version==2&&nonzero(b.grant)&&nonzero(b.leaf));
 // Validate every role by metadata and retained namespace witnesses before reading or appending any ledger content.
 journal.scope().burn(b.grant);journal.validate();journal.scope().roles(b,lane);
 auto initial=load(journal);if(nonzero(initial.pending))throw Review{};require(!initial.last.count(b.grant));
 append(journal,prepared,b);
 try{
  require(eq(b,confirm.body));check_restore(b,initial);auto s=fingerprint(lane.source_parent,true),d=fingerprint(lane.dest_parent,true),bk=fingerprint(lane.backup_parent,true);
  require(eq(s,b.srcdir)&&eq(d,b.dstdir)&&eq(bk,b.backupdir)&&!eq(s,d)&&!eq(s,bk)&&!eq(d,bk)&&s.volume==d.volume&&d.volume==bk.volume&&
    b.subject.key.volume==s.volume&&b.backup.key.volume==bk.volume&&!eq(b.subject.key,b.backup.key));
  auto j=journal.scope().log_key();require(j.volume==s.volume&&!eq(j,b.subject.key)&&!eq(j,b.backup.key));
  auto linked=open_leaf(lane.source_parent,b.leaf);auto baseline=open_leaf(lane.backup_parent,b.leaf);
  require(eq(snapshot(linked.h),b.subject)&&eq(snapshot(lane.subject),b.subject)&&eq(snapshot(baseline.h),b.backup)&&eq(snapshot(lane.backup),b.backup)&&
     b.subject.size==b.backup.size&&eq(b.subject.hash,b.backup.hash));
 }catch(...){append(journal,refused,b);throw;}
 // Collision is known not to have changed the namespace. Unknown NT results and
 // all post-move verification failures leave PREPARED: no automatic retry.
 try{move_exact(lane.subject,lane.dest_parent,b.leaf);}catch(const Conflict&){append(journal,refused,b);throw;}catch(...){journal.uncertain=true;throw Review{};}
 try{
  if(force_post_move_review)throw Review{};
  auto newly_opened=open_leaf(lane.dest_parent,b.leaf);require(eq(snapshot(newly_opened.h),b.subject)&&eq(snapshot(lane.subject),b.subject));
  append(journal,verified,b);
 }catch(...){journal.uncertain=true;throw Review{};}
}
} // namespace pi::w1f
