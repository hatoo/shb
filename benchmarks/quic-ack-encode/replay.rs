#![allow(dead_code)]
mod quic {pub mod frame;pub mod varint;pub mod packet;}
use quic::frame::put_ack;
use std::hint::black_box;
fn cpu()->u64 {
 let mut t=libc::timespec{tv_sec:0,tv_nsec:0};
 assert_eq!(unsafe{libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID,&mut t)},0);
 t.tv_sec as u64*1_000_000_000+t.tv_nsec as u64
}
fn vi(b:&[u8],i:&mut usize)->u64{
 let first=b[*i];let w=1<<(first>>6);let mut v=u64::from(first&63);
 for &x in &b[*i+1..*i+w]{v=(v<<8)|u64::from(x)}
 *i+=w;v
}
fn encode(b:&mut Vec<u8>,v:u64){
 let w:usize=if v<64{1}else if v<16384{2}else if v<1<<30{4}else{8};
 let a=(v|((w.trailing_zeros() as u64)<<(8*w-2))).to_be_bytes();
 b.extend_from_slice(&a[8-w as usize..]);
}
fn oracle(r:&[(u64,u64)],delay:u64)->Vec<u8>{
 let mut b=vec![2];let (l,h)=r[0];encode(&mut b,h);encode(&mut b,delay);encode(&mut b,(r.len()-1)as u64);encode(&mut b,h-l);
 let mut prev=l;
 for &(l,h) in &r[1..]{encode(&mut b,prev-h-2);encode(&mut b,h-l);prev=l;}
 b
}
struct Record{r:Box<[(u64,u64)]>,delay:u64,wire:Vec<u8>}
fn main(){
 let args:Vec<_>=std::env::args().collect();let path=&args[1];let reps:usize=args[2].parse().unwrap();let mut seed:u64=args[3].parse().unwrap();let mode=&args[4];
 let mut records=Vec::new();
 if path!="synthetic"{
  let raw=std::fs::read(path).unwrap();let mut i=0;
  while i<raw.len(){
   let n=u16::from_le_bytes(raw[i..i+2].try_into().unwrap())as usize;i+=2;let b=&raw[i..i+n];i+=n;let mut j=0;
   assert_eq!(vi(b,&mut j),2);let h=vi(b,&mut j);let delay=vi(b,&mut j);let count=vi(b,&mut j);let l=h-vi(b,&mut j);let mut r=vec![(l,h)];let mut prev=l;
   for _ in 0..count{let h=prev-vi(b,&mut j)-2;let l=h-vi(b,&mut j);r.push((l,h));prev=l;}
   assert_eq!(j,b.len());assert_eq!(oracle(&r,delay),b);records.push(Record{r:r.into(),delay,wire:b.to_vec()});
  }
 }else{
  for i in 0..4096{
   seed^=seed<<13;seed^=seed>>7;seed^=seed<<17;
   let h=match mode.as_str(){"small"=>seed%64,"medium"=>64+seed%16000,"large"=>16384+seed%1_000_000,"wide"=>(1<<30)+seed%((1<<62)-(1<<30)),_=>32768+seed%1_000_000};
   let delay=if mode=="wide"{seed.rotate_left(11)% (1<<62)}else if i%5==0{seed%16384}else{seed%64};
   let span=if mode=="wide"{seed.rotate_left(3)% (h+1)}else if mode=="many"{seed%16}else{seed%128.min(h+1)};
   let mut r=vec![(h-span,h)];
   if mode=="many" {let mut prev=h-span;for j in 0..(i%31+1){let h=prev-2-j as u64;let l=h-seed.rotate_left(j as u32)%32;r.push((l,h));prev=l;}}
   let wire=oracle(&r,delay);records.push(Record{r:r.into(),delay,wire});
  }
 }
 let mut out=Vec::with_capacity(1350);let prefix=if mode=="prefixed"{17}else{0};let mut expected=0u64;
 for rec in &records{out.clear();out.resize(prefix,0x42);put_ack(&mut out,&rec.r,rec.delay);assert_eq!(&out[prefix..],rec.wire);assert!(out[..prefix].iter().all(|&b|b==0x42));expected=expected.wrapping_add(out.len()as u64);}
 for i in 0..8{
  let rounds=if i<3{reps/4+1}else{reps};let start=cpu();let mut d=0u64;
  for _ in 0..rounds{for rec in &records{
   out.truncate(prefix);
   put_ack(black_box(&mut out),black_box(&rec.r),black_box(rec.delay));
   d=d.wrapping_add(black_box(out.as_slice()).len()as u64);
  }}
  let ns=cpu()-start;assert_eq!(d,expected.wrapping_mul(rounds as u64));
  if i>=3{println!("{{\"cpu_ns\":{ns},\"frames\":{},\"digest\":{expected}}}",rounds*records.len());}
 }
}
