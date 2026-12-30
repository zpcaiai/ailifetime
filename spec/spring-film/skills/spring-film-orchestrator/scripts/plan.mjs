// Offline reference only. No credentials, network client, or charge authority.
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { pathToFileURL } from "node:url";
const read = path => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const digest = text => createHash("sha256").update(text).digest("hex");
export function plan(layout="landscape", tails=true) {
  if (!["landscape","portrait"].includes(layout)) throw Error("INVALID_LAYOUT");
  const sheets = read("../../spring-film-characters/references/"+layout+".json");
  const spec = read("../../spring-film-shots/references/"+layout+".json");
  const tasks = sheets.map(({id,depends,text})=>({id,kind:"image",depends,prompt:text}));
  const add = (id,kind,depends,prompt,seconds=0) => tasks.push({id,kind,depends,prompt,seconds});
  // First validate contact, frontal pose and back view, then fill in the other scenes.
  for (const n of [2,5,7,1,3,4,6]) {
    const s=spec.shots[n-1];
    if(s.number!==n || s.startFrame!==96*(n-1) || s.frameCount!==(n===7?144:96)) throw Error("TIMELINE");
    add("F"+n,"image",s.sheetIds,s.firstPrompt);
    if(tails && s.lastPrompt) add("T"+n,"image",["F"+n],s.lastPrompt);
  }
  for (const s of spec.shots) {
    const n=s.number;
    const inputs=["F"+n];
    if(tails && s.lastPrompt) inputs.push("T"+n);
    add("V"+n,"video",inputs,s.videoPrompt,s.frameCount/spec.fps);
  }
  const manifest={version:spec.version,aspect:spec.aspect,frames:spec.frames,fps:spec.fps,tasks};
  return {...manifest,planDigest:digest(JSON.stringify(manifest))};
}

// store must implement atomic claim + budget reservation, completion, and reconciliation.
// adapter must check private object provenance and current consent on every access.
export async function drive({ctx,layout,tails,store,adapter,gate}) {
  const p=plan(layout,tails);
  if (!ctx?.tenant || !ctx.actor || !ctx.job || !ctx.photo || !ctx.consent ||
      !ctx.modelRevision || ctx.approvedPlan!==p.planDigest || !Number.isSafeInteger(ctx.capMinor) ||
      ctx.capMinor<=0 || !(await gate.authorized(ctx))) throw Error("NO_AUTHORITY");
  const outputs = new Map([["photo",ctx.photo]]);
  for (const task of p.tasks) {
    const refs=task.depends.map(k=>outputs.get(k));
    if(refs.some(x=>!x)) throw Error("MISSING_REFERENCE");
    const key=digest(JSON.stringify([ctx.tenant,ctx.actor,ctx.job,ctx.consent,ctx.modelRevision,
      p.planDigest,task.id,refs]));
    if (!await gate.authorized(ctx)) throw Error("REVOKED");
    const amount=await adapter.quote(task,p.aspect);
    if (!Number.isSafeInteger(amount) || amount<0) throw Error("NO_QUOTE");
    const rec=await store.claim(ctx,key,amount);
    let asset;
    if (rec.state==="complete") asset=rec.asset;
    else if (rec.state==="new") {
      // Interrupted claims must never become "new" merely because a lease expired.
      if (!await gate.authorized(ctx)) throw Error("REVOKED");
      try {
        asset=await adapter.generate({ctx,key,task,refs,aspect:p.aspect});
        if (!asset || !await gate.authorized(ctx)) throw Error("OUTPUT_HELD");
        await store.complete(ctx,key,asset);
      } catch (error) {
        await store.hold(ctx,key);
        throw error;
      }
    } else throw Error("RECONCILE_FIRST");
    if (!asset || !await gate.accept(ctx,task,asset,refs)) throw Error("REVIEW_"+task.id);
    outputs.set(task.id,asset);
  }
  if (!await gate.authorized(ctx)) throw Error("REVOKED");
  const clips=Array.from({length:7},(_,i)=>outputs.get("V"+(i+1)));
  if (new Set(clips).size!==7) throw Error("DUPLICATE_CLIP");
  return {clips,planDigest:p.planDigest,frames:p.frames,aspect:p.aspect};
}
if (process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href) {
  console.log(JSON.stringify(plan(process.argv[2],!process.argv.includes("--first-only")),null,2));
}
