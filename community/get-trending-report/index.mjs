import crypto from 'node:crypto';
import zlib from 'node:zlib';

const REGION = process.env.AWS_REGION || 'ap-northeast-2';
const SSM_CONFIG_PARAM = process.env.SSM_CONFIG_PARAM || '/autosca/config';
const CONFIG_CACHE_TTL_MS = 60_000;
const MAX_REPORT_BYTES = 16 * 1024 * 1024;
const SESSION_TOKEN_PATTERN = /^[a-f0-9]{64}$/;

function buildHeaders(event, config) {
    const allowed = config?.cors?.allowed_origins ?? [];
    const origin = event?.headers?.origin ?? event?.headers?.Origin ?? '';
    return {
        'Content-Type': 'application/json',
        'Cache-Control': 'no-store',
        ...(Array.isArray(allowed) && allowed.includes(origin)
            ? { 'Access-Control-Allow-Origin': origin } : {}),
        'Access-Control-Allow-Credentials': 'true',
        'Access-Control-Allow-Methods': 'GET, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type',
        Vary: 'Origin'
    };
}

function respond(event, config, statusCode, payload) {
    return { statusCode, headers: buildHeaders(event, config), body: JSON.stringify(payload) };
}

function extractCookie(event, name) {
    const pairs = [...(Array.isArray(event?.cookies) ? event.cookies : [])];
    const header = event?.headers?.cookie ?? event?.headers?.Cookie;
    if (typeof header === 'string') pairs.push(...header.split(';'));
    for (const pair of pairs) {
        const i = pair.indexOf('=');
        if (i >= 0 && pair.slice(0, i).trim() === name) return pair.slice(i + 1).trim();
    }
    return '';
}

async function requireSession(event, config, docClient, GetCommand) {
    const name = config?.auth?.session_cookie_name;
    const table = config?.tables?.auth_session;
    if (!name || !table) throw new Error('Missing session configuration');
    const token = extractCookie(event, name);
    if (!SESSION_TOKEN_PATTERN.test(token)) return false;
    const sessionId = crypto.createHash('sha256').update(token).digest('hex');
    const { Item } = await docClient.send(new GetCommand({
        TableName: table, Key: { session_id: sessionId }, ConsistentRead: true
    }));
    return Boolean(Item?.user_uuid && Number.isFinite(Number(Item.expires_at)) &&
        Number(Item.expires_at) > Math.floor(Date.now() / 1000));
}

// Actual trending-report uses a DynamoDB String containing base64(gzip(JSON)).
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

function getTableName(config, env) {
    const table = env.TRENDING_REPORT_TABLE || config?.tables?.community_trending_report;
    if (!table) throw new Error('Missing TRENDING_REPORT_TABLE / tables.community_trending_report');
    return table;
}

function getMethod(event) {
    return event?.requestContext?.http?.method ?? event?.httpMethod ?? 'GET';
}

// Dependency injection is used only to enable local tests without AWS credentials.
export function createHandler({ getConfig, docClient, GetCommand, ScanCommand, env = process.env }) {
    return async (event = {}) => {
        let config;
        try {
            config = await getConfig();
            const method = getMethod(event);
            if (method === 'OPTIONS') return { statusCode: 200, headers: buildHeaders(event, config), body: '' };
            if (method !== 'GET') return respond(event, config, 405, { result: false, data: '허용되지 않는 HTTP Method입니다.' });

            // Public access is disabled unless explicitly approved and configured.
            if (env.TRENDING_PUBLIC_READ !== 'true' &&
                !(await requireSession(event, config, docClient, GetCommand))) {
                return respond(event, config, 401, { result: false, data: '로그인이 필요합니다.' });
            }
            const tableName = getTableName(config, env);
            const qs = event.queryStringParameters ?? {};
            const postId = typeof qs.postId === 'string' ? qs.postId.trim() : '';
            if (!postId || Buffer.byteLength(postId, 'utf8') > 2048) {
                return respond(event, config, 400, { result: false, data: 'postId 쿼리 스트링은 필수 값입니다.' });
            }
            const { Item } = await docClient.send(new GetCommand({
                TableName: tableName, Key: { postId }
            }));
            if (!Item) return respond(event, config, 404, { result: false, data: '해당 트렌딩 보고서를 찾을 수 없습니다.' });
            const report = decodeReport(Item.report);
            const response = respond(event, config, 200, {
                result: true, postId: Item.postId, github_url: Item.github_url, data: report
            });
            // Conservative guard: synchronous Lambda response limit includes escaped proxy body.
            if (Buffer.byteLength(JSON.stringify(response), 'utf8') > 5 * 1024 * 1024) {
                return respond(event, config, 413, { result: false, data: '보고서가 너무 큽니다. 분할 조회가 필요합니다.' });
            }
            return response;
        } catch (error) {
            // Do not return internal AWS errors, tokens, configuration or raw report contents.
            console.error('[trending]', error?.name ?? 'Error', error?.message ?? 'Unknown error');
            return respond(event, config, 500, { result: false, data: '트렌딩 보고서를 조회하지 못했습니다.' });
        }
    };
}

let productionHandlerPromise;
async function initialize() {
    const [{ DynamoDBClient }, { DynamoDBDocumentClient, GetCommand, ScanCommand },
        { SSMClient, GetParameterCommand }] = await Promise.all([
        import('@aws-sdk/client-dynamodb'), import('@aws-sdk/lib-dynamodb'), import('@aws-sdk/client-ssm')
    ]);
    const docClient = DynamoDBDocumentClient.from(new DynamoDBClient({ region: REGION }));
    const ssmClient = new SSMClient({ region: REGION });
    let cachedConfig, cachedConfigAt = 0;
    async function getConfig() {
        if (cachedConfig && Date.now() - cachedConfigAt < CONFIG_CACHE_TTL_MS) return cachedConfig;
        const res = await ssmClient.send(new GetParameterCommand({ Name: SSM_CONFIG_PARAM, WithDecryption: true }));
        if (!res?.Parameter?.Value) throw new Error('Missing SSM configuration');
        cachedConfig = JSON.parse(res.Parameter.Value);
        cachedConfigAt = Date.now();
        return cachedConfig;
    }
    return createHandler({ getConfig, docClient, GetCommand, ScanCommand });
}

export const handler = async (event) => {
    try {
        productionHandlerPromise ??= initialize();
        const run = await productionHandlerPromise;
        return await run(event);
    } catch (error) {
        productionHandlerPromise = undefined;
        console.error('[trending-init]', error?.name ?? 'Error', error?.message ?? 'Unknown error');
        return respond(event, null, 500, { result: false, data: 'Lambda 초기화에 실패했습니다.' });
    }
};
