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

export function createLikeHandler({db,GetCommand,TransactWriteCommand,TransactGetCommand,getConfig,env=process.env},desired){
 const verb=desired?'POST':'DELETE',methods=verb+', OPTIONS';
 return async(e={})=>{let c;try{
 c=await getConfig();if(methodOf(e)==='OPTIONS')return response(e,c,200,undefined,methods);
 if(methodOf(e)!==verb)throw new HttpError(405,'허용되지 않는 HTTP Method입니다.');
 // Cookie-authenticated mutations must come from an explicitly allowed browser origin.
 if(!allowedOrigin(e,c))throw new HttpError(403,'허용되지 않는 요청 출처입니다.');
 if(!/^application\/json(?:\s*;|$)/i.test(header(e,'content-type')??''))throw new HttpError(415,'Content-Type은 application/json이어야 합니다.');
 const uid=await session(e,c,db,GetCommand);if(!uid)throw new HttpError(401,'로그인이 필요합니다.');
 let body;try{const raw=e.isBase64Encoded?Buffer.from(e.body??'','base64').toString('utf8'):e.body;if(typeof raw!=='string'||Buffer.byteLength(raw)>4096)throw Error();body=JSON.parse(raw);}catch{throw new HttpError(400,'잘못된 JSON 요청입니다.');}
 const postId=body?.postId;if(typeof postId!=='string'||!postId.trim()||postId!==postId.trim()||Buffer.byteLength(postId)>512)throw new HttpError(400,'postId가 필요합니다.');
 const {reports,likes}=tables(c,env);
 const state=async()=>{const r=await db.send(new TransactGetCommand({TransactItems:[{Get:{TableName:reports,Key:{postId},ProjectionExpression:'postId'}},{Get:{TableName:likes,Key:userKey(postId,uid)}},{Get:{TableName:likes,Key:countKey(postId)}}]}));const [report,reaction,counter]=r.Responses??[];if(!report?.Item)throw new HttpError(404,'보고서를 찾을 수 없습니다.');const likeCount=countOf(counter?.Item);if(reaction?.Item&&likeCount===0)throw new Error('Inconsistent like counter');return {postId,likeCount,isLiked:Boolean(reaction?.Item)};};
 for(let attempt=0;attempt<4;attempt++){
  const before=await state();if(before.isLiked===desired)return response(e,c,200,{result:true,data:before},methods);
  const reaction=desired?{Put:{TableName:likes,Item:{...userKey(postId,uid),createdAt:new Date().toISOString()},ConditionExpression:'attribute_not_exists(postId)'}}:{Delete:{TableName:likes,Key:userKey(postId,uid),ConditionExpression:'attribute_exists(postId)'}};
  const update={TableName:likes,Key:countKey(postId),UpdateExpression:'ADD likeCount :delta',ConditionExpression:desired?'attribute_not_exists(likeCount) OR likeCount >= :zero':'likeCount > :zero',ExpressionAttributeValues:{':delta':desired?1:-1,':zero':0}};
  try{await db.send(new TransactWriteCommand({TransactItems:[{ConditionCheck:{TableName:reports,Key:{postId},ConditionExpression:'attribute_exists(postId)'}},reaction,{Update:update}]}));return response(e,c,200,{result:true,data:await state()},methods);}catch(err){if(!['TransactionCanceledException','TransactionConflictException'].includes(err?.name))throw err;if(attempt===3){const after=await state();if(after.isLiked===desired)return response(e,c,200,{result:true,data:after},methods);throw new HttpError(409,'동시 요청 충돌 또는 좋아요 상태 오류입니다. 다시 시도해주세요.');}await delay(25*2**attempt);}
 }
 }catch(err){return fail(e,c,err,methods);}};
}
export const postHandler=production(deps=>createLikeHandler(deps,true));
export const deleteHandler=production(deps=>createLikeHandler(deps,false));

export { postHandler as handler };
