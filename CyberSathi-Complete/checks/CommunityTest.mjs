import {PGlite} from '@electric-sql/pglite'
import fs from 'node:fs'
import assert from 'node:assert/strict'
const db=new PGlite()
const uid=n=>'10000000-1000-4100-a100-'+String(n).padStart(12,'0')
const key='d'.repeat(64)
const sql=fs.readFileSync(new URL('../extras/supabase/migrations/002_community.sql',import.meta.url),'utf8')
await db.exec(`create role anon;create role authenticated;create schema auth;create table auth.users(id uuid primary key);
create function auth.uid() returns uuid language sql as $$ select current_setting('test.uid',true)::uuid $$;
insert into auth.users values ('${uid(1)}'),('${uid(2)}'),('${uid(3)}');`)
await db.exec(sql)
await db.exec(sql)
const login=async n=>db.exec("reset role;set role authenticated;set test.uid='"+uid(n)+"';")
const vote=async (remove=false,k=key)=>db.query('select public.campaign_report($1,$2)',[k,remove])
const feed=async()=> (await db.query('select public.campaign_feed() as data')).rows[0].data
await db.exec('set role anon')
await assert.rejects(feed)
await assert.rejects(vote)
await login(1)
await assert.rejects(()=>db.query('select * from public.campaign_votes'))
await assert.rejects(()=>vote(false,'unacceptable'))
await vote();await vote();assert.deepEqual(await feed(),{})
await login(2);await vote();await login(3);assert.deepEqual(await feed(),{[key]:2})
await vote(true);assert.deepEqual(await feed(),{[key]:2})
await login(1);await vote(true);assert.deepEqual(await feed(),{})
await vote()
await db.exec("reset role;update public.campaign_votes set reported_at=now()-interval '31 days';")
await login(2);assert.deepEqual(await feed(),{})
for(let i=1;i<=30;i++)await vote(false,i.toString(16).padStart(64,'a'))
await assert.rejects(vote)
console.log('Passed: role isolation, two-account threshold, duplicate votes, third-party read, withdrawal, expiry, quota')
await db.close()
