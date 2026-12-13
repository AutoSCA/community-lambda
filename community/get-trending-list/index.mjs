import crypto from 'node:crypto';
export const methodOf=e=>e?.requestContext?.http?.method??e?.httpMethod??'';
export const header=(e,name)=>Object.entries(e?.headers??{}).find(([k])=>k.toLowerCase()===name)?.[1];
export const allowedOrigin=(e,c)=>Array.isArray(c?.cors?.allowed_origins)&&c.cors.allowed_origins.includes(header(e,'origin'));
export function response(e,c,statusCode,payload,methods='GET, OPTIONS'){
 return {statusCode,headers:{'Content-Type':'application/json','Cache-Control':'no-store',...(allowedOrigin(e,c)?{'Access-Control-Allow-Origin':header(e,'origin')}:{}),'Access-Control-Allow-Credentials':'true','Access-Control-Allow-Methods':methods,'Access-Control-Allow-Headers':'Content-Type',Vary:'Origin'},body:payload===undefined?'':JSON.stringify(payload)};
}
export class HttpError extends Error{constructor(status,message){super(message);this.status=status;}}
export function cookie(e,name){
 const sources=[...(Array.isArray(e?.cookies)?e.cookies:[]),...Object.entries(e?.headers??{}).filter(([k])=>k.toLowerCase()==='cookie').map(([,v])=>v),...Object.entries(e?.multiValueHeaders??{}).filter(([k])=>k.toLowerCase()==='cookie').flatMap(([,v])=>Array.isArray(v)?v:[v])];
 const vals=new Set();for(const line of sources){if(typeof line!=='string')continue;for(const part of line.split(';')){const i=part.indexOf('=');if(i>=0&&part.slice(0,i).trim()===name)vals.add(part.slice(i+1).trim());}}
 return vals.size===1?[...vals][0]:'';
}
export async function session(e,c,db,GetCommand){
 const name=c?.auth?.session_cookie_name,table=c?.tables?.auth_session;
 if(!name||!table)throw new Error('Missing auth config');
 const token=cookie(e,name);if(!/^[a-f0-9]{64}$/.test(token))return null;
 const session_id=crypto.createHash('sha256').update(token).digest('hex');
 const {Item}=await db.send(new GetCommand({TableName:table,Key:{session_id},ConsistentRead:true}));
 if(typeof Item?.user_uuid!=='string'||!Item.user_uuid||Item.user_uuid==='#COUNT'||!Number.isFinite(Number(Item.expires_at))||Number(Item.expires_at)<=Math.floor(Date.now()/1000))return null;
 return Item.user_uuid;
}
export const countKey=postId=>({postId,user_uuid:'#COUNT'});
export const userKey=(postId,user_uuid)=>({postId,user_uuid});
export const countOf=item=>{const n=item?.likeCount??0;if(!Number.isSafeInteger(n)||n<0)throw new Error('Invalid like counter');return n;};
export function tables(c,env){const reports=env.TRENDING_REPORT_TABLE||c?.tables?.community_trending_report;const likes=env.TRENDING_LIKE_TABLE||c?.tables?.community_trending_like;if(!reports||!likes||reports===likes)throw new Error('Missing/invalid trending table config');return {reports,likes};}
export const delay=ms=>new Promise(r=>setTimeout(r,ms));
export function fail(e,c,err,methods){if(err instanceof HttpError)return response(e,c,err.status,{result:false,data:err.message},methods);console.error('[trending-likes]',err?.name??'Error');return response(e,c,500,{result:false,data:'요청 처리에 실패했습니다.'},methods);}
export async function batchGet(db,BatchGetCommand,table,keys,projection){
 const out=[];for(let i=0;i<keys.length;i+=20){let pending={[table]:{Keys:keys.slice(i,i+20),ConsistentRead:true,...(projection??{})}};for(let n=0;Object.keys(pending).length;n++){if(n>=6)throw new HttpError(503,'조회 요청이 많습니다. 다시 시도해주세요.');const r=await db.send(new BatchGetCommand({RequestItems:pending}));out.push(...(r.Responses?.[table]??[]));pending=r.UnprocessedKeys??{};if(Object.keys(pending).length)await delay(25*2**n);}}
 return out;
}
export function production(factory){let promise;return async e=>{try{promise??=(async()=>{const [{DynamoDBClient},sdk,{SSMClient,GetParameterCommand}]=await Promise.all([import('@aws-sdk/client-dynamodb'),import('@aws-sdk/lib-dynamodb'),import('@aws-sdk/client-ssm')]);const region=process.env.AWS_REGION||'ap-northeast-2';const db=sdk.DynamoDBDocumentClient.from(new DynamoDBClient({region}));const ssm=new SSMClient({region});let c,at=0;return factory({db,...sdk,env:process.env,getConfig:async()=>{if(c&&Date.now()-at<60000)return c;const r=await ssm.send(new GetParameterCommand({Name:process.env.SSM_CONFIG_PARAM||'/autosca/config',WithDecryption:true}));c=JSON.parse(r.Parameter.Value);at=Date.now();return c;}});})();return await (await promise)(e);}catch(err){promise=undefined;return fail(e,null,err,'GET, POST, DELETE, OPTIONS');}};}

import zlib from 'node:zlib';
const MAX_REPORT_BYTES=16*1024*1024;
export function decodeReport(raw) {
    let value;
    if (typeof raw === 'string') {
        value = JSON.parse(zlib.gunzipSync(Buffer.from(raw, 'base64'), {
            maxOutputLength: MAX_REPORT_BYTES
        }).toString('utf8'));
    } else if (raw instanceof Uint8Array) {
        value = JSON.parse(zlib.gunzipSync(Buffer.from(raw), {
            maxOutputLength: MAX_REPORT_BYTES
        }).toString('utf8'));
    } else {
        throw new Error('Unsupported report storage type');
    }
    if (!value || typeof value !== 'object' || Array.isArray(value) ||
        !value.summary || !Array.isArray(value.vulnerabilities)) {
        throw new Error('Invalid normalized report');
    }
    return value;
}

export function summarize(item) {
                try {
                    const report = decodeReport(item.report);
                    const s = report.summary;
                    if (!Number.isFinite(s.total) || !Number.isFinite(s.affectedPackages) ||
                        !s.bySeverity || !s.byTool) throw new Error('Invalid summary');
                    return {
                        postId: item.postId,
                        github_url: item.github_url,
                        generatedAt: report.generatedAt ?? null,
                        ecosystems: report.target?.ecosystems ?? [],
                        summary: {
                            total: s.total,
                            affectedPackages: s.affectedPackages,
                            bySeverity: s.bySeverity,
                            byTool: s.byTool,
                            detectedByMultipleTools: s.detectedByMultipleTools ?? null
                        },
                        report_available: true
                    };
                } catch {
                    // Do not pretend a corrupted or missing report has zero vulnerabilities.
                    return { postId: item.postId, github_url: item.github_url,
                        generatedAt: null, ecosystems: [], summary: null, report_available: false };
                }
}
const encode=x=>Buffer.from(JSON.stringify(x)).toString('base64url');
function parseCursor(raw,sort){if(raw===undefined)return null;try{if(typeof raw!=='string'||!/^[A-Za-z0-9_-]{1,4096}$/.test(raw))throw Error();const x=JSON.parse(Buffer.from(raw,'base64url').toString('utf8'));if(sort==='likes'){if(x.sort!=='likes'||!Number.isSafeInteger(x.offset)||x.offset<0||x.offset>500)throw Error();}else if(typeof x.postId!=='string'||!x.postId||Object.keys(x).length!==1)throw Error();return x;}catch{throw new HttpError(400,'잘못된 cursor입니다.');}}
export function createListHandler({db,GetCommand,ScanCommand,BatchGetCommand,getConfig,env=process.env}){
 return async(e={})=>{let c;try{c=await getConfig();if(methodOf(e)==='OPTIONS')return response(e,c,200);if(methodOf(e)!=='GET')throw new HttpError(405,'허용되지 않는 HTTP Method입니다.');
 const uid=await session(e,c,db,GetCommand);if(!uid&&env.TRENDING_PUBLIC_READ!=='true')throw new HttpError(401,'로그인이 필요합니다.');
 const {reports,likes}=tables(c,env),qs=e.queryStringParameters??{},sort=qs.sort??'default';if(!['default','likes'].includes(sort))throw new HttpError(400,'sort는 default 또는 likes여야 합니다.');
 const raw=String(qs.limit??'20'),limit=Number(raw);if(!/^[0-9]{1,3}$/.test(raw)||limit<1||limit>100)throw new HttpError(400,'limit은 1~100 사이의 정수여야 합니다.');
 const cursor=parseCursor(qs.cursor,sort);let items=[],next=null;const counts=new Map();
 const fetchCounts=async ids=>{const rows=await batchGet(db,BatchGetCommand,likes,ids.map(countKey));for(const row of rows)counts.set(row.postId,countOf(row));};
 if(sort==='likes'){
  const ids=new Set();let key,calls=0;do{const r=await db.send(new ScanCommand({TableName:reports,ProjectionExpression:'postId',...(key?{ExclusiveStartKey:key}:{})}));for(const row of r.Items??[])ids.add(row.postId);key=r.LastEvaluatedKey&&Object.keys(r.LastEvaluatedKey).length?r.LastEvaluatedKey:undefined;if(ids.size>500||++calls>=40&&key)throw new HttpError(503,'인기순 조회 범위를 초과했습니다. 순위 인덱스가 필요합니다.');}while(key);
  const all=[...ids];await fetchCounts(all);all.sort((a,b)=>(counts.get(b)??0)-(counts.get(a)??0)||(a<b?-1:a>b?1:0));const offset=cursor?.offset??0,page=all.slice(offset,offset+limit);
  const rows=await batchGet(db,BatchGetCommand,reports,page.map(postId=>({postId})),{ProjectionExpression:'postId, github_url, #report',ExpressionAttributeNames:{'#report':'report'}});const byId=new Map(rows.map(r=>[r.postId,r]));items=page.map(id=>byId.get(id)).filter(Boolean);next=offset+limit<all.length?encode({sort:'likes',offset:offset+limit}):null;
 }else{let key=cursor??undefined,calls=0;do{const r=await db.send(new ScanCommand({TableName:reports,ProjectionExpression:'postId, github_url, #report',ExpressionAttributeNames:{'#report':'report'},Limit:limit-items.length,...(key?{ExclusiveStartKey:key}:{})}));items.push(...(r.Items??[]));key=r.LastEvaluatedKey&&Object.keys(r.LastEvaluatedKey).length?r.LastEvaluatedKey:undefined;}while(key&&items.length<limit&&++calls<10);next=key?encode({postId:key.postId}):null;await fetchCounts(items.map(x=>x.postId));}
 const liked=new Set();if(uid){const rows=await batchGet(db,BatchGetCommand,likes,items.map(x=>userKey(x.postId,uid)));for(const row of rows)liked.add(row.postId);}
 const data=items.map(x=>({...summarize(x),likeCount:counts.get(x.postId)??0,isLiked:uid?liked.has(x.postId):false}));
 return response(e,c,200,{result:true,data,authenticated:Boolean(uid),pagination:{limit,count:data.length,next_cursor:next,has_next:Boolean(next),sort}});
 }catch(err){return fail(e,c,err,'GET, OPTIONS');}};
}
export const handler=production(createListHandler);
