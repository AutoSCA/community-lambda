import {methodOf,header,allowedOrigin,response,HttpError,session,countKey,userKey,countOf,tables,delay,fail,production} from './common.mjs';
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
