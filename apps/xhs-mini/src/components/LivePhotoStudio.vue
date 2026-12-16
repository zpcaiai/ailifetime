<template>
  <view class="studio">
    <view v-if="!purchase" class="card">
      <text class="title">指定年龄照片</text>
      <text class="copy">{{ PHOTO_CONSENT_TEXT }}</text>
      <checkbox-group @change="acceptConsent">
        <label><checkbox value="self" :checked="accepted" :disabled="!accepted && (busy || Boolean(asset))" />我已满18岁，是照片中唯一出镜人，并授权处理本次照片</label>
      </checkbox-group>
      <button :disabled="busy || !accepted || Boolean(asset)" @click="uploadPhoto">
        {{ asset ? '照片已上传' : '选择并上传照片' }}
      </button>
      <input v-model="currentAge" type="number" :disabled="busy || Boolean(quoteInput)" placeholder="本人现在的年龄" />
      <input v-model="targetAge" type="number" :disabled="busy || Boolean(quoteInput)" placeholder="想查看的年龄" />
      <button :disabled="busy || !asset || Boolean(purchase)" @click="quote">获取服务端报价</button>
    </view>
    <view v-if="purchase" class="card">
      <text class="copy">订单 {{ purchase.purchaseId }}</text>
      <text class="copy">金额 ¥{{ (purchase.amountMinor / 100).toFixed(2) }}</text>
      <text class="copy">{{ ['closed', 'refunded', 'failed'].includes(purchase.paymentState) ? paymentLabel(purchase.paymentState) : purchase.readyCount === 1 ? '生成结果已就绪' : purchase.paymentState === 'paid' ? '付款已确认' : '等待服务端确认付款' }}</text>
      <button :disabled="busy" @click="refresh">刷新订单</button>
      <button v-if="purchase.paymentState === 'paid' && !purchase.readyCount" :disabled="busy" @click="fulfill">提交或恢复生成</button>
      <button v-if="purchase.result" :disabled="busy" @click="saveResult">保存 AI 照片到相册</button>
      <text v-if="purchase.result" class="copy">AI 艺术示意，非真实未来预测。保存时将请求相册权限。</text>
      <button :disabled="busy" @click="newPhoto">开始新照片</button>
    </view>
    <view class="card">
      <text class="title">历史照片订单</text>
      <button :disabled="busy" @click="loadHistory()">查询我的照片订单</button>
      <view v-for="order in history" :key="order.purchaseId" class="history-order">
        <text class="copy">{{ order.title }} · ¥{{ (order.amountMinor / 100).toFixed(2) }}</text>
        <text class="copy">{{ order.purchaseId }}</text>
        <text class="copy">{{ paymentLabel(order.paymentState) }} · {{ order.createdAt.slice(0, 10) }}</text>
        <button v-if="order.sku === 'selected-age'" :disabled="busy" @click="restoreHistory(order)">查看照片订单</button>
        <text v-else class="copy">此类订单请在原购买入口继续。</text>
      </view>
      <text v-if="historyLoaded && !history.length" class="copy">本页没有照片订单。</text>
      <button v-if="nextCursor && history.length < 200" :disabled="busy" @click="loadHistory(false)">加载更多照片订单</button>
      <text v-if="nextCursor && history.length >= 200" class="copy">本次最多展示200条，请在原购买入口查询更早记录。</text>
    </view>
    <text v-if="message" class="copy" role="status">{{ message }}</text>
  </view>
</template>

<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref, watch } from 'vue';
import { apiClient, createIdempotencyKey, photoRequestForCurrentSession, setAccessToken, captureSessionContinuity } from '../services/api';
import { chooseAndUploadXhsPhoto, type PhotoRequest } from '../services/real-photo-upload';
import {
  createXhsPhotoPurchase, fulfillXhsPhotoPurchase, PHOTO_CONSENT_TEXT, refreshXhsPhotoPurchase,
  listXhsPhotoPurchases, verifiedPhotoActor, type PhotoPurchase, type PhotoQuote, type PhotoPurchaseSummary,
} from '../services/real-photo-generation';
import { exchangePlatformSession } from '../utils/xhs-platform';
import { reconcileXhsPhotoExports, saveXhsPhotoResult } from '../services/real-photo-export';

const props = defineProps<{ active: boolean }>();
const accepted = ref(false);
const currentAge = ref('');
const targetAge = ref('');
const busy = ref(false);
const message = ref('');
const asset = ref<{ assetId: string; actorId: string; request: PhotoRequest } | null>(null);
const quoteInput = ref<{ key: string; currentAge: number; targetAge: number } | null>(null);
const purchase = ref<PhotoPurchase | null>(null);
const history = ref<PhotoPurchaseSummary[]>([]);
const historyLoaded = ref(false);
const nextCursor = ref<string | null>(null);
let historyRequest: PhotoRequest | null = null;
let historyCursors = new Set<string>();
let purchaseId: string | null = null;
let purchaseQuote: PhotoQuote | undefined;
let purchaseRequest: PhotoRequest | null = null;
let uploadScope: { isCurrent: () => boolean; pendingDigests: Set<string> } | undefined;
let pageVersion = 0;
let consentVersion = 0;
let disposed = false;

function clearMedia() {
  pageVersion++;
  if (uploadScope && !uploadScope.isCurrent()) uploadScope = undefined;
  accepted.value = false;
  asset.value = null;
  quoteInput.value = null;
  purchase.value = null;
  currentAge.value = '';
  targetAge.value = '';
  clearHistory();
  message.value = '';
}

function clearHistory() {
  history.value = [];
  historyLoaded.value = false;
  nextCursor.value = null;
  historyRequest = null;
  historyCursors = new Set<string>();
}

function paymentLabel(state: string): string {
  const labels: Record<string, string> = { pending: '付款待确认', paid: '已付款', closed: '已关闭', refunded: '已退款', failed: '处理失败' };
  return labels[state];
}

watch(() => props.active, (active) => {
  if (!active) clearMedia();
  else if (!busy.value) {
    if (reconcileLocalPhotos() && purchaseId) void refresh();
  }
});
onMounted(reconcileLocalPhotos);
onBeforeUnmount(() => {
  disposed = true;
  uploadScope = undefined;
  purchaseId = null;
  purchaseQuote = undefined;
  purchaseRequest = null;
  clearMedia();
});

function reconcileLocalPhotos(): boolean {
  try { reconcileXhsPhotoExports(); return true; }
  catch { message.value = '本地照片清理未完成，请重新打开小程序后重试。'; return false; }
}

function acceptConsent(event: { detail: { value: string[] } }) {
  if (disposed || !props.active) return;
  if (event.detail.value.includes('self')) {
    if (!busy.value && !asset.value) accepted.value = true;
    return;
  }
  if (!accepted.value) return;
  consentVersion++;
  purchaseId = null;
  purchaseQuote = undefined;
  purchaseRequest = null;
  clearMedia();
  message.value = '已停止本次照片操作。已提交的请求可从历史订单查询；撤回服务端授权请前往隐私中心。';
}

async function connectedRequest(isCurrent: () => boolean): Promise<{ request: PhotoRequest; actorId: string }> {
  const check = () => { if (!isCurrent()) throw new Error('PHOTO_OPERATION_CANCELLED'); };
  check();
  try {
    const request = photoRequestForCurrentSession();
    const actorId = await verifiedPhotoActor(request);
    check();
    return { request, actorId };
  } catch (error) {
    check();
    if (!(error instanceof Error) ||
        !['MINI_PROGRAM_LOGIN_REQUIRED', 'API_HTTP_401'].includes(error.message)) throw error;
    const sameSession = captureSessionContinuity();
    const checkLogin = () => { check(); if (!sameSession()) throw new Error('MINI_PROGRAM_SESSION_CHANGED'); };
    const session = await exchangePlatformSession(request => { checkLogin(); return apiClient.exchangeMiniProgramSession(request); });
    checkLogin();
    if (session?.platform !== 'mp-xhs') throw new Error('MINI_PROGRAM_LOGIN_REQUIRED');
    setAccessToken(session.access_token);
    const request = photoRequestForCurrentSession();
    const actorId = await verifiedPhotoActor(request);
    check();
    return { request, actorId };
  }
}

async function run(operation: (isCurrent: () => boolean) => Promise<void>, failure: string) {
  if (disposed || !props.active || busy.value) return;
  const version = pageVersion;
  const isCurrent = () => !disposed && props.active && version === pageVersion;
  busy.value = true;
  message.value = '';
  try { await operation(isCurrent); }
  catch (error) {
    if (isCurrent()) {
      if (error instanceof Error && 'requiresReconciliation' in error && error.requiresReconciliation === true) {
        message.value = '上传状态尚未确认，请先核对作品或联系客服，暂勿重复上传。';
      } else if (error instanceof Error && 'cleanupRequired' in error && error.cleanupRequired === true) {
        message.value = '本地照片清理未完成，请稍后重试；暂勿重新选择照片。';
      } else if (error instanceof Error && ['MINI_PROGRAM_SESSION_CHANGED', 'MINI_PROGRAM_LOGIN_REQUIRED', 'API_HTTP_401', 'API_HTTP_403'].includes(error.message)) {
        purchaseId = null;
        purchaseQuote = undefined;
        purchaseRequest = null;
        clearMedia();
        message.value = '登录或授权已变化，请重新查询自己的订单。';
      } else message.value = failure;
    }
  }
  finally {
    busy.value = false;
    // A return while this operation was pending could not refresh in the watch.
    if (!disposed && props.active && version !== pageVersion && purchaseId) void refresh();
  }
}

async function uploadPhoto() {
  if (!accepted.value || asset.value) return;
  await run(async (isCurrent) => {
    const connection = await connectedRequest(isCurrent);
    const uploaded = await chooseAndUploadXhsPhoto(
      connection.request, createIdempotencyKey('xhs-upload'), isCurrent, () => {
        if (!uploadScope?.isCurrent()) {
          uploadScope = { isCurrent: captureSessionContinuity(), pendingDigests: new Set() };
        }
        return uploadScope.pendingDigests;
      },
    );
    if (isCurrent()) asset.value = { ...connection, ...uploaded };
  }, '暂时无法上传。请确认登录，并选择 4 MiB 以内、至少 512×512 的本人 JPEG 照片。');
}

async function quote() {
  const source = asset.value;
  const consent = consentVersion;
  if (!source || !accepted.value) return;
  if (!/^\d{1,3}$/.test(String(currentAge.value).trim()) || !/^\d{1,3}$/.test(String(targetAge.value).trim()) ||
      Number(currentAge.value) < 18 || Number(currentAge.value) > 100 || Number(targetAge.value) > 100) {
    message.value = '请填写有效年龄。本人年龄须为 18 至 100 岁。';
    return;
  }
  await run(async (isCurrent) => {
    quoteInput.value ??= { key: createIdempotencyKey('xhs-photo'), currentAge: Number(currentAge.value), targetAge: Number(targetAge.value) };
    const intent = quoteInput.value;
    const result = await createXhsPhotoPurchase(source.request, {
      assetId: source.assetId, actorId: source.actorId, currentAge: intent.currentAge, targetAge: intent.targetAge,
    }, intent.key, isCurrent);
    if (disposed || consent !== consentVersion) return;
    purchaseId = result.purchaseId;
    purchaseRequest = source.request;
    purchaseQuote = { purchaseId: result.purchaseId, amountMinor: result.amountMinor,
      scopeSha256: result.scopeSha256, priceVersion: result.priceVersion, targetAge: result.targetAge };
    if (isCurrent()) purchase.value = result;
  }, '未取得报价，请保留当前照片和年龄后重试。');
}

async function refresh() {
  const id = purchaseId;
  const request = purchaseRequest;
  if (!id || !request) return;
  await run(async (isCurrent) => {
    const result = await refreshXhsPhotoPurchase(request, id, purchaseQuote);
    if (isCurrent()) purchase.value = result;
  }, '暂时无法查询订单。');
}

async function fulfill() {
  const id = purchaseId;
  const request = purchaseRequest;
  if (!id || !request || purchase.value?.paymentState !== 'paid') return;
  await run(async (isCurrent) => {
    if (!isCurrent()) return;
    const result = await fulfillXhsPhotoPurchase(request, id, purchaseQuote, isCurrent);
    if (isCurrent()) purchase.value = result;
  }, '生成状态待确认，请先刷新订单。');
}

async function saveResult() {
  const quoted = purchaseQuote;
  const request = purchaseRequest;
  if (!quoted || !request || !purchase.value?.result) return;
  await run(async (isCurrent) => {
    await saveXhsPhotoResult(request, quoted, createIdempotencyKey('xhs-export'), isCurrent);
    if (isCurrent()) message.value = '已保存到相册。';
  }, '未能确认保存完成，请检查相册权限后重试；若已保存，请勿重复操作。');
}

async function loadHistory(reset = true) {
  if (!reset && (!nextCursor.value || !historyRequest || history.value.length >= 200)) return;
  await run(async (isCurrent) => {
    const cursor = reset ? undefined : nextCursor.value ?? undefined;
    const captured = reset ? null : historyRequest;
    if (reset) clearHistory();
    try {
      const request = captured ?? (await connectedRequest(isCurrent)).request;
      if (!isCurrent()) return;
      const page = await listXhsPhotoPurchases(request, cursor);
      if (!isCurrent()) return;
      const visited = new Set(reset ? [] : historyCursors);
      visited.add(cursor ?? '');
      const items = reset ? page.items : [...history.value, ...page.items];
      if (new Set(items.map(order => order.purchaseId)).size !== items.length || items.length > 200 ||
          (page.nextCursor && visited.has(page.nextCursor))) throw new Error('PHOTO_HISTORY_CHANGED');
      history.value = items;
      historyLoaded.value = true;
      nextCursor.value = page.nextCursor;
      historyCursors = visited;
      historyRequest = request;
    } catch (error) {
      if (isCurrent()) clearHistory();
      throw error;
    }
  }, '暂时无法查询历史订单，请重新查询。');
}

async function restoreHistory(item: PhotoPurchaseSummary) {
  const selected = history.value.find(order => order.purchaseId === item.purchaseId);
  const request = historyRequest;
  if (!selected || selected.sku !== 'selected-age' || !request) return;
  const expected: PhotoQuote = purchaseQuote?.purchaseId === selected.purchaseId ? { ...purchaseQuote } : {
    purchaseId: selected.purchaseId, amountMinor: selected.amountMinor, priceVersion: selected.priceVersion,
  };
  await run(async (isCurrent) => {
    purchase.value = null;
    asset.value = null;
    quoteInput.value = null;
    accepted.value = false;
    purchaseId = null;
    purchaseQuote = undefined;
    purchaseRequest = null;
    try {
      const result = await refreshXhsPhotoPurchase(request, selected.purchaseId, expected);
      if (!isCurrent()) return;
      purchaseId = result.purchaseId;
      purchaseRequest = request;
      purchaseQuote = { purchaseId: result.purchaseId, amountMinor: result.amountMinor,
        scopeSha256: result.scopeSha256, priceVersion: result.priceVersion, targetAge: result.targetAge };
      purchase.value = result;
    } catch (error) {
      if (isCurrent()) clearHistory();
      throw error;
    }
  }, '暂时无法恢复此订单，请重新查询历史记录。');
}

function newPhoto() {
  if (busy.value || disposed || !props.active) return;
  purchaseId = null;
  purchaseQuote = undefined;
  purchaseRequest = null;
  clearMedia();
  message.value = '可以选择新照片。此前订单可从历史记录重新查询。';
}
</script>

<style scoped>
.studio { padding: 24rpx; }
.title, .copy { display: block; margin-bottom: 20rpx; }
.title { font-size: 32rpx; font-weight: 700; }
button, input, checkbox-group { margin-top: 20rpx; }
input { padding: 16rpx; border: 1px solid #ddd; }
.history-order { margin-top: 24rpx; padding-top: 24rpx; border-top: 1px solid #ddd; word-break: break-all; }
</style>
