// Tests only: no traffic may leave the disposable local fixture.
const target=process.env.BIRD_FIXTURE;
if(!/^http:\/\/host\.docker\.internal:[0-9]+$/.test(target))throw Error('local fixture required');
const real=globalThis.fetch;
globalThis.fetch=(url,opts)=>{
  const u=new URL(url);
  if(u.origin!=='https://muninn.pew-pew.xyz'||!['/v1/rpc'].includes(u.pathname))throw Error('fixture outbound disabled');
  return real(target+u.pathname,opts);
};
