const installer = "#!/usr/bin/env bash\nset -euo pipefail\nBASE=https://pns.vortexnodes.site\nVERSION=1.0.0\nfail() { printf '[PNS] ERROR: %s\\n' \"$*\" >&2; exit 1; }\n[[ ${EUID} -eq 0 ]] || fail \"Run with sudo.\"\nrole=\"${1:-${PNS_DEFAULT_ROLE:-}}\"\nif [[ -z \"$role\" ]]; then\n  printf '\\nPNS | Para Network Service\\n\\n  1) Controller\\n  2) Relay\\n  3) Client agent\\n  4) Update\\n  5) Uninstall\\n  0) Exit\\n\\n'\n  [[ -r /dev/tty ]] || fail \"Specify controller, relay, agent, update or uninstall.\"\n  read -r -p 'Select an option: ' role </dev/tty\nfi\ncase \"$role\" in\n  1|controller) role=controller ;;\n  2|relay) role=relay ;;\n  3|agent|client) role=agent ;;\n  4|update) role=update ;;\n  5|uninstall) role=uninstall ;;\n  0|exit) exit 0 ;;\n  *) fail \"Invalid installation mode.\" ;;\nesac\nif [[ $# -gt 0 ]]; then shift; fi\ncase \"$(uname -m)\" in\n  x86_64|amd64) arch=amd64 ;;\n  aarch64|arm64) arch=arm64 ;;\n  *) fail \"Unsupported architecture.\" ;;\nesac\nfor tool in curl sha256sum tar mktemp; do\n  command -v \"$tool\" >/dev/null || fail \"Missing dependency: $tool\"\ndone\ntmp=\"$(mktemp -d)\"\ntrap 'rm -rf -- \"$tmp\"' EXIT\narchive=\"pns-${VERSION}-linux-${arch}.tar.gz\"\nrelease=\"$BASE/releases/$VERSION\"\nprintf '[PNS] Checking release %s (%s) ...\\n' \"$VERSION\" \"$arch\"\ncurl --proto '=https' -fsS --retry 2 --connect-timeout 10 --max-time 30 \"$release/$archive.sha256\" -o \"$tmp/checksum\" || fail \"No verified PNS release is published yet. No system changes made.\"\nread -r expected _ < \"$tmp/checksum\"\n[[ \"$expected\" =~ ^[a-fA-F0-9]{64}$ ]] || fail \"Invalid release checksum.\"\ncurl --proto '=https' -fsS --retry 2 --connect-timeout 10 --max-time 600 \"$release/$archive\" -o \"$tmp/$archive\" || fail \"Release download failed.\"\nprintf '%s  %s\\n' \"$expected\" \"$tmp/$archive\" | sha256sum -c - || fail \"Release checksum mismatch.\"\nmkdir \"$tmp/package\"\ntar --extract --gzip --file \"$tmp/$archive\" --directory \"$tmp/package\" --no-same-owner --no-same-permissions\ncd \"$tmp/package\"\n[[ -f \"installers/$role.sh\" ]] || fail \"Release does not contain the selected installer.\"\nexport PNS_VERSION=\"$VERSION\" PNS_CONTROLLER_URL=\"$BASE\"\nbash \"installers/$role.sh\" \"$@\"\n";
const modes = new Set(['controller','relay','agent','update','uninstall']);
const releasePattern = /^\/releases\/1\.0\.0\/(pns-1\.0\.0-linux-(amd64|arm64)\.tar\.gz(?:\.sha256)?)$/;
const headers = {'X-Content-Type-Options':'nosniff','Cache-Control':'no-store'};
function reply(body,status=200,type='text/plain; charset=utf-8',head=false){return new Response(head?null:body,{status,headers:{...headers,'Content-Type':type}});}
export default {async fetch(request,env){
 const url=new URL(request.url), path=url.pathname, head=request.method==='HEAD';
 if(path==='/install.sh' || /^\/installers\/[a-z]+\.sh$/.test(path)){
   if(request.method!=='GET'&&!head)return reply('Method not allowed\n',405);
   const mode=path==='/install.sh'?'':path.slice(12,-3);
   if(mode&&!modes.has(mode))return reply('Not found\n',404);
   const body=mode?installer.replace('set -euo pipefail\n','set -euo pipefail\nPNS_DEFAULT_ROLE='+mode+'\n'):installer;
   return reply(body,200,'text/x-shellscript; charset=utf-8',head);
 }
 if(releasePattern.test(path)){
   if(request.method!=='GET'&&!head)return reply('Method not allowed\n',405);
   if(!env.RELEASES)return reply('No PNS release has been published.\n',503);
   const key=path.slice(1);
   const object=head?await env.RELEASES.head(key):await env.RELEASES.get(key);
   if(!object)return reply('Release not published.\n',503);
   return new Response(head?null:object.body,{headers:{...headers,'Content-Type':path.endsWith('.sha256')?'text/plain; charset=utf-8':'application/gzip','Content-Length':String(object.size),'ETag':object.httpEtag}});
 }
 if(path.startsWith('/releases/'))return reply('Not found\n',404);
 if(env.CONTROLLER_ORIGIN){
   const origin=new URL(env.CONTROLLER_ORIGIN);
   if(origin.protocol!=='https:'||origin.hostname===url.hostname)return reply('Controller origin misconfigured.\n',503);
   const target=new URL(origin);target.pathname=url.pathname;target.search=url.search;
   return fetch(new Request(target,request),{redirect:'manual'});
 }
 if(path==='/distribution/status')return reply(JSON.stringify({service:'PNS distribution',version:'1.0.0',releaseStorageConfigured:!!env.RELEASES,controllerConfigured:!!env.CONTROLLER_ORIGIN}),200,'application/json',head);
 if(path==='/')return reply('PNS — Para Network Service\nInstaller: https://pns.vortexnodes.site/install.sh\nRelease publication and controller origin are pending.\n',200,'text/plain; charset=utf-8',head);
 return reply('PNS controller is not configured.\n',503);
}};