// Included in single. Only fixed roots and bounded, canonical components.
// The request identifies a candidate, never grants authorization.
#include "protected_create.hpp"
static bool preapproved=false;
static h::Stamp approved_stamp{};
static ULONGLONG approved_at{};

static void parse_descriptor(const std::wstring& text) {
    require(text.size()>242 && text.size()<=1024 && text.size()%2==0);
    auto digit=[](wchar_t c) {
        require((c>=L'0'&&c<=L'9')||(c>=L'a'&&c<=L'f'));
        return c<=L'9'?c-L'0':c-L'a'+10;
    };
    auto& d=p::descriptor;
    for(size_t i=0;i<text.size();i+=2)d.push_back(BYTE(digit(text[i])*16+digit(text[i+1])));
    for(auto byte:h::hash(d.data(),d.size())) {
        p::slot+=L"0123456789abcdef"[byte>>4];
        p::slot+=L"0123456789abcdef"[byte&15];
    }
    memcpy(&p::volume,d.data()+1,8);
    memcpy(p::parent_id.data(),d.data()+9,16);
    require(p::volume && !memcmp(d.data()+1,d.data()+25,8));
    memcpy(p::file_id.data(),d.data()+33,16);
    require(h::nz(p::file_id)&&h::nz(p::parent_id)&&p::file_id!=p::parent_id);
    memcpy(&p::bytes,d.data()+49,8);
    require(p::bytes && p::bytes<=134217728);
    for(int i=0;i<64;i++){digit(d[57+i]);p::sha[i]=char(d[57+i]);}
    auto& dirs=p::components;
#ifdef PI_PANEL
    require((d[0]==1 || d[0]==2) && p::bytes<=33554432);
    p::x86=d[0]==1;
    dirs={L"Common Files",L"Adobe",L"CEP",L"extensions"};
#else
    if(d[0]==3)dirs={L"Adobe",L"Common",L"Plug-ins",L"7.0",L"MediaCore"};
    else {
        require(d[0]>=20 && d[0]<=39);
        dirs={L"Adobe",L"Adobe After Effects "+std::to_wstring(2000+d[0]),L"Support Files",L"Plug-ins"};
    }
#endif
    std::wstring rel(d.begin()+121,d.end());
    size_t start=0;
    for(unsigned depth=0;;depth++) {
        auto stop=rel.find(L'/',start);
        auto part=rel.substr(start,stop-start);
        require(depth<=8 && !part.empty() && part.size()<=96 && part.back()!=L' ' && part.back()!=L'.');
        auto safe=part;
        for(auto& c:safe)if(c==L' '||c==L'+'||c==L'\''||c==L'('||c==L')')c=L'_';
        part_ok(safe);
        auto folded=lower(part);
        require(folded.find(L" .")==part.npos && folded.rfind(L"adobe",0)!=0);
        if(stop==rel.npos) {
            require(part.size()<std::size(p::basename) && ((folded.front()>=L'a'&&folded.front()<=L'z')||
                    (folded.front()>=L'0'&&folded.front()<=L'9')));
#ifdef PI_PANEL
            require(depth==0 && part.size()>=2 && part==safe);
            for(auto prefix:{L"com.adobe.",L"com.redgiant.",L"com.maxon.",L"cc_libraries_panel"})
                require(folded.rfind(prefix,0)!=0);
#else
            require(part.size()>4 && folded.substr(part.size()-4)==L".aex");
#endif
            std::copy(part.begin(),part.end(),p::basename);
            break;
        }
        require(d[0]>=3 && part.front()!=L' ');
        if(d[0]>=20 && depth==0)
            for(auto builtin:{L"effects",L"format",L"extensions",L"keyframe",L"cineware by maxon"})
                require(folded!=builtin);
        dirs.push_back(part);
        start=stop+1;
    }
    for(auto& name:dirs)p::parts.push_back(name.c_str());
}

static void approve_put(HANDLE parent) {
    auto src=g::exact_leaf(parent,false);
    check_acl(src.h);
    auto path=g::dos(parent)+L"\\"+p::basename;
    require(g::dos(src.h)==path);
    approved_stamp=h::stamp(g::read(parent,src.h));
    verify(approved_stamp);
    h::Plan plan{};
    plan.original=approved_stamp;plan.direction=h::Dir::put;plan.nonce=h::fresh();
    approved_at=GetTickCount64();
    h::authorize(plan,parent,confirm);
    require(h::eq(h::stamp(g::read(parent,src.h)),approved_stamp));
    preapproved=true;
}

static Lease catalog_slot(bool create) {
    auto app=anchor();
    auto root=app.handles.back().h;
#ifndef PI_PRIVATE_TEST
    require(g::dos(root)==LR"(C:\Program Files)");
#endif
    auto open_or_create=[&](HANDLE parent,const wchar_t* name,bool& made)->Handle {
        try {return directory(parent,name,false);}
        catch(const Denied&) {
            require(create && preapproved);
            made=true;
            return create_new(parent,name,true); // FILE_CREATE never repairs an existing object
        }
    };
    bool base_new=false,slot_new=false;
    app.handles.push_back(open_or_create(root,p::folder,base_new));
    auto base=app.handles.back().h;
    app.handles.push_back(open_or_create(base,p::slot.c_str(),slot_new));
    auto dir=app.handles.back().h;
    const auto& d=p::descriptor;
    if(slot_new) {
        auto q=create_new(dir,L"quarantine",true);
        auto b=create_new(dir,L"backup",true);
        auto j=write_new(dir,L"operations.bin",d.data(),0);
        h::Enroll issued{1,g::identity(dir,true),g::identity(q.h,true),g::identity(b.h,true),j};
        write_new(dir,L"scope.bin",&issued,sizeof(issued));
        write_new(dir,L"item.bin",d.data(),DWORD(d.size()));
    }
    auto item=relative(dir,L"item.bin",false);
    check_acl(item.h);
    std::vector<BYTE> saved(d.size());DWORD n{};
    require(h::length(item.h)==d.size() && ReadFile(item.h,saved.data(),DWORD(saved.size()),&n,nullptr)
            && n==d.size() && saved==d);
    return app;
}
