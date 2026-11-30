export function assertPublicUrl(value:string):URL {
 const u=new URL(value);
 const host=u.hostname.toLowerCase().replace(/^\[|\]$/g,'').replace(/\.$/,'');
 if(!['http:','https:'].includes(u.protocol)||u.username||u.password) throw new Error('Somente HTTP/HTTPS público, sem credenciais na URL.');
 if(u.port && !['80','443'].includes(u.port)) throw new Error('Somente portas HTTP/HTTPS padrão.');
 if(host==='localhost'||!host.includes('.')||/\.(?:localhost|local|internal|test|invalid|example|onion)$/.test(host)) throw new Error('Endereços locais e reservados não são permitidos.');
 if(host.includes(':')) throw new Error('Endereços IPv6 literais não são aceitos. Use um domínio público.');
 if(/^\d+\.\d+\.\d+\.\d+$/.test(host)) {
 const [a=0,b=0]=host.split('.').map(Number);
 if(a===0||a===10||a===127||a===169&&b===254||a===172&&b>=16&&b<=31||a===192&&b===168||a===100&&b>=64&&b<=127||a>=224||a===198&&(b===18||b===19)||a===192&&(b===0||b===2)||a===198&&b===51||a===203&&b===0) throw new Error('Endereço reservado ou privado bloqueado.');
 }
 return u;
}
/** DNS is checked through a fixed public resolver; target input never controls the resolver URL. */
export async function validatePublicDns(host:string,fetcher:typeof fetch=fetch):Promise<void> {
 if(/^\d+\.\d+\.\d+\.\d+$/.test(host)) return;
 const results=await Promise.all(['A','AAAA'].map(async type=>{
 const r=await fetcher(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=${type}`,{headers:{accept:'application/dns-json'},signal:AbortSignal.timeout(5000)});
 if(!r.ok) throw new Error('Não foi possível validar o DNS público.');
 return await r.json() as {Answer?:{type:number;data:string}[]};
 }));
 let found=false;
 for(const result of results) for(const a of result.Answer??[]) {
 if(a.type===1){assertPublicUrl(`https://${a.data}`);found=true;}
 if(a.type===28){const ip=a.data.toLowerCase();if(!/^[23][0-9a-f]{3}:/.test(ip)||/^(?:2001:db8|2001:0:|2002:)/.test(ip))throw new Error('DNS aponta para rede reservada.');found=true;}
 }
 if(!found) throw new Error('O alvo não possui endereço público validável.');
}
export function inScope(url:string,origin:string):boolean { try {return assertPublicUrl(url).origin===origin;}catch{return false;} }
