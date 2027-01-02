#![allow(dead_code)]
mod quic {pub mod frame;pub mod varint;pub mod packet;}
use quic::frame::{Frame,Iter};
use std::hint::black_box;
fn cpu()->u64 {
 let mut t=libc::timespec{tv_sec:0,tv_nsec:0};
 assert_eq!(unsafe{libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID,&mut t)},0);
 t.tv_sec as u64*1_000_000_000+t.tv_nsec as u64
}
fn mix(d:u64,v:u64)->u64{d.rotate_left(7).wrapping_mul(0x517cc1b727220a95).wrapping_add(v)}
fn digest(data:&[u8])->u64 {
 let mut d=0;
 for f in Iter::new(black_box(data)){
  let f=f.unwrap();
  d=mix(d,match f {
   Frame::Ack{largest,delay,first_range,ranges,range_count}=> {
    let mut q=mix(mix(mix(mix(2,largest),delay),first_range),range_count);
    for &x in ranges{q=mix(q,u64::from(x))}
    q
   },
   Frame::Ping=>1,
   Frame::Padding=>0,
   Frame::Stream{id,offset,fin,data}=>mix(mix(mix(mix(3,id),offset),fin as u64),data.len() as u64),
   _=>panic!("unexpected {f:?}")
  });
 }
 d
}
fn vi(buf:&[u8],pos:&mut usize)->u64{
 let first=buf[*pos];let width=1usize<<(first>>6);
 let mut v=u64::from(first&63);
 for &b in &buf[*pos+1..*pos+width]{v=(v<<8)|u64::from(b)}
 *pos+=width;v
}
// Independent wire oracle; generated controls cover nonminimal widths,
// multiple ranges and ECN, and concatenated STREAM/PING/ACK frames.
fn reference(buf:&[u8])->u64{
 let mut i=0;let mut d=0;
 while i<buf.len(){
  let kind=vi(buf,&mut i);
  let v=match kind{
   0=>{while i<buf.len()&&buf[i]==0{i+=1}0},
   1=>1,
   2|3=>{
    let largest=vi(buf,&mut i);let delay=vi(buf,&mut i);let count=vi(buf,&mut i);let first=vi(buf,&mut i);
    let start=i;for _ in 0..count{vi(buf,&mut i);vi(buf,&mut i);}
    let mut q=mix(mix(mix(mix(2,largest),delay),first),count);
    for &x in &buf[start..i]{q=mix(q,u64::from(x))}
    if kind==3{for _ in 0..3{vi(buf,&mut i);}}
    q
   },
   8..=15=>{let id=vi(buf,&mut i);let offset=if kind&4!=0{vi(buf,&mut i)}else{0};let n=if kind&2!=0{vi(buf,&mut i) as usize}else{buf.len()-i};i+=n;assert!(i<=buf.len());mix(mix(mix(mix(3,id),offset),(kind&1!=0) as u64),n as u64)},
   _=>panic!("unexpected type {kind}")
  };
  d=mix(d,v);
 }
 d
}
fn put(buf:&mut Vec<u8>,v:u64,w:usize){
 let t=(w.trailing_zeros() as u64)<<(w*8-2);
 assert!(v<(1u64<<(w*8-2)));
 buf.extend_from_slice(&(v|t).to_be_bytes()[8-w..]);
}
fn main() {
 let a:Vec<_>=std::env::args().collect();let path=&a[1];let rounds:usize=a[2].parse().unwrap();let mut seed:u64=a[3].parse().unwrap();let mode=&a[4];
 let mut data=Vec::new();
 if path!="synthetic" {
  let raw=std::fs::read(path).unwrap();let mut i=0;
  while i<raw.len(){let n=u16::from_le_bytes(raw[i..i+2].try_into().unwrap()) as usize;i+=2;data.push(raw[i..i+n].to_vec());i+=n;}
 } else {
  for i in 0..4096 {
   seed^=seed<<13;seed^=seed>>7;seed^=seed<<17;
   let mut b=Vec::new();
   if mode=="stream" || mode=="mixed"&&i%2==0{
    b.push(0x0f);put(&mut b,((i as u64)<<2)+0x4000,4);put(&mut b,0,1);put(&mut b,13,1);b.extend([42;13]);if i%3==0{b.extend([0;5]);}
   }else{
    let ecn=mode=="ecn";let range_count=if mode=="ranges"{i%7+1}else{0};
    put(&mut b,if ecn{3}else{2},if mode=="wide"{2}else{1});
    let widths=if mode=="wide"{[1,2,4,8]}else{[1,2,4,4]};
    let w=widths[i%4];put(&mut b,seed&((1u64<<(8*w-2))-1),w);
    let w=if mode=="wide"{widths[(i+1)%4]}else{[1,1,2,1][i%4]};put(&mut b,seed.rotate_left(7)&((1u64<<(8*w-2))-1),w);
    put(&mut b,range_count as u64,if mode=="wide"{widths[(i+2)%4]}else{1});
    let w=if mode=="wide"{widths[(i+3)%4]}else{[1,2,1,4][i%4]};put(&mut b,seed.rotate_left(13)&((1u64<<(8*w-2))-1),w);
    for j in 0..range_count{put(&mut b,j as u64,1);put(&mut b,j as u64+64,2);}
    if ecn{for j in 0..3{put(&mut b,j,1);}}
   }
   if i%2==0{b.push(1)}
   data.push(b);
  }
 }
 if mode=="with-stream"{
  for (i,b) in data.iter_mut().enumerate(){if i%2==0{b.extend([0x0b,0x04,1,42]);}else{b.push(1)}}
 }
 assert!(!data.is_empty());
 let expected=data.iter().fold(0u64,|s,b|{let v=reference(b);assert_eq!(digest(b),v);s.wrapping_add(v)});
 for i in 0..8{
  let reps=if i<3{rounds/4+1}else{rounds};let start=cpu();let mut d=0u64;
  for _ in 0..reps{for b in &data{d=d.wrapping_add(black_box(digest(b)));}}
  let ns=cpu()-start;assert_eq!(d,expected.wrapping_mul(reps as u64));
  if i>=3{println!("{{\"cpu_ns\":{ns},\"frames\":{},\"digest\":{expected}}}",reps*data.len());}
 }
}
