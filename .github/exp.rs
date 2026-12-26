use std::ffi::c_void; use std::io::{Read,Write}; use std::os::windows::io::*; use std::process::Command; use std::thread;
type H=*mut c_void;
#[link(name="kernel32")] unsafe extern "system" {
 fn CreateNamedPipeW(n:*const u16,o:u32,m:u32,max:u32,a:u32,b:u32,t:u32,s:*const c_void)->H;
 fn ConnectNamedPipe(h:H,o:*mut c_void)->i32; fn DisconnectNamedPipe(h:H)->i32; fn GetLastError()->u32;
 fn CreateFileW(n:*const u16,a:u32,s:u32,sa:*const c_void,c:u32,f:u32,t:H)->H; fn CloseHandle(h:H)->i32; }
fn w(s:&str)->Vec<u16>{s.encode_utf16().chain([0]).collect()}
fn serve(name:&str,open:u32,mode:u32){ for i in 0..4 { let n=name.to_string(); 
  let h=unsafe{CreateNamedPipeW(w(&n).as_ptr(),open,mode,4,0,65536,0,std::ptr::null())} as usize;
  if h as isize==-1 {println!("  create {}",unsafe{GetLastError()});}
  thread::spawn(move||{ let mut f=unsafe{std::fs::File::from_raw_handle(h as _)}; loop { let r=unsafe{ConnectNamedPipe(h as H,std::ptr::null_mut())}; let e=if r==0 {unsafe{GetLastError()}} else {0};
    let mut b=vec![]; let mut t=[0u8;4096]; while let Ok(k@1..)=f.read(&mut t){b.extend(&t[..k]);} println!("  [{n} #{i}] connect {r}/{e} got {:?}",String::from_utf8_lossy(&b)); unsafe{DisconnectNamedPipe(h as H);} } }); } }
fn main(){ let a:Vec<String>=std::env::args().collect(); let (lldb,prog)=(&a[1],&a[2]);
 for (k,(open,mode)) in [("in",(1u32,0u32)),("inrej",(1,8)),("duplex",(3,0)),("over",(1|0x40000000,8))].iter().enumerate().map(|(i,x)|(i,(x.0,x.1))) .map(|(_,x)|x) {
  if k=="over"{continue} let p=format!(r"\\.\pipe\t-{}-{k}",std::process::id()); serve(&p,open,mode); thread::sleep(std::time::Duration::from_millis(100));
  for c in [2u32,3,4,5] { for fl in [0u32,0x80000000] { let h=unsafe{CreateFileW(w(&p).as_ptr(),0x40000000,7,std::ptr::null(),c,fl,std::ptr::null_mut())}; let e=unsafe{GetLastError()};
    if h as isize==-1 {println!("{k} disposition {c} flags {fl:x}: error {e}")} else { println!("{k} disposition {c} flags {fl:x}: ok"); let mut f=unsafe{std::fs::File::from_raw_handle(h as _)}; let _=f.write_all(b"hi"); } thread::sleep(std::time::Duration::from_millis(50)); } } }
 let id=std::process::id(); let base=format!(r"\\.\pipe\t-{id}-l"); serve(&base,1,8); thread::sleep(std::time::Duration::from_millis(100));
 let file=std::env::temp_dir().join("o.txt").display().to_string();
 for path in [file.clone(), base.clone(), format!("//./pipe/t-{id}-l"), format!(r"\\?\pipe\t-{id}-l"), format!(r"\\localhost\pipe\t-{id}-l")] {
  println!("=== {path}"); let o=Command::new(lldb).args(["--batch","-o",&format!("settings set target.output-path {path}"),"-o",&format!("settings set target.error-path {path}"),"-o","settings set target.input-path NUL","-o","settings show target.output-path","-o","log enable lldb process target host platform","-o",&format!("target create {prog}"),"-o","run"]).output().unwrap();
  thread::sleep(std::time::Duration::from_millis(500));
  let t=String::from_utf8_lossy(&o.stdout).into_owned()+&String::from_utf8_lossy(&o.stderr); for l in t.lines(){ if ["output-path","one","two","std","file action","exited","launched","error","pty","PTY"].iter().any(|x|l.contains(x)) {println!("{}",&l[..l.len().min(300)]);} }
  println!("file: {:?}",std::fs::read_to_string(&file)); let _=std::fs::remove_file(&file); }
}
