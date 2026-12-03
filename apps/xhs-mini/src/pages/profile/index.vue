<template>
  <view class="page-container">
    <view v-if="IS_SANDBOX_MODE" class="card card-desc">当前为本地预览，订单、分享和隐私请求使用演示数据。</view>
    <!-- 订单与实物相册履约查询 -->
    <view v-if="IS_SANDBOX_MODE || routedOrderId" class="card">
      <view class="section-title">订单与履约</view>
      <view v-if="currentOrder" class="order-box">
        <text class="order-line">订单号：{{ currentOrder.id }}</text>
        <text class="order-line">状态：{{ currentOrder.state }}</text>
        <text class="order-line">金额：¥{{ (currentOrder.amount_minor / 100).toFixed(2) }}</text>
      </view>
      <text v-if="orderMessage" class="card-desc">{{ orderMessage }}</text>
      <button class="btn-secondary" :loading="orderBusy" :disabled="orderBusy" @click="handleQueryOrder">
        {{ IS_SANDBOX_MODE ? '查询演示订单' : '刷新订单状态' }}
      </button>
      <button v-if="canPay" class="btn-secondary" :disabled="orderBusy" @click="handlePayOrder">继续支付</button>
    </view>

    <!-- 分享短链即时撤销 -->
    <view v-if="IS_SANDBOX_MODE" class="card">
      <view class="section-title">撤销分享短链</view>
      <button class="btn-secondary" @click="handleRevokeShare">
        {{ shareRevoked ? '已撤销分享' : '撤销最近分享短链' }}
      </button>
    </view>
    <view v-else class="card card-desc">当前照片仅供本人私有查看和保存，分享功能暂未开放。</view>

    <!-- 数据权利与全链路删除收据 (B70-R03 / B72-R05) -->
    <view class="card">
      <view class="section-title">隐私权、撤回同意与全链路删除</view>
      <text class="card-desc">仅处理本人的授权和数据。提交将撤回当前同意；下游清理和双人复核需以工单为准，提交不表示删除完成。</text>

      <view class="rights-actions">
        <button class="btn-danger" :disabled="rightsPending" @click="handleSubmitDeletion('delete')">
          申请删除数据
        </button>
        <button class="btn-outline" :disabled="rightsPending" @click="handleSubmitDeletion('withdraw-consent')">
          撤回出镜人授权
        </button>
      </view>

      <button v-if="!IS_SANDBOX_MODE" class="btn-secondary" :disabled="rightsPending" @click="handleQueryPrivacy">刷新权利工单（最多50条）</button>
      <text v-if="privacyMessage" class="card-desc">{{ privacyMessage }}</text>
      <view v-for="item in privacyCases" :key="item.requestId" class="receipt-box">
        <text class="receipt-line">工单：{{ item.requestId }}</text>
        <text class="receipt-line">状态：{{ privacyStatus(item.status) }}</text>
        <text class="receipt-line">传播成功 {{ item.progress.succeeded }}/{{ item.progress.total }}，待处理 {{ item.progress.pending }}，阻塞 {{ item.progress.blocked }}，失败 {{ item.progress.failed }}</text>
        <text class="receipt-line">复核通过 {{ item.review.approvals }}/2，拒绝 {{ item.review.denials }}</text>
        <text class="receipt-line">目标处理时间：{{ item.dueAt }}</text>
      </view>
      <view v-if="IS_SANDBOX_MODE && rightsCase" class="receipt-box">
        <text class="receipt-line">权利工单号：{{ rightsCase.id }}</text>
        <text class="receipt-line">处理状态：{{ rightsCase.state }}</text>
        <text class="receipt-line">演示目标时间：{{ rightsCase.target_at }}</text>
      </view>
    </view>

  </view>
</template>

<script setup lang="ts">
import { ref } from 'vue';
import { onHide, onLoad, onShow, onUnload } from '@dcloudio/uni-app';
import type { Order, RightsCase } from '@ailifetime/contracts';
import {
  apiClient,
  IS_SANDBOX_MODE,
  getCurrentPlatformChannel,
  getLatestOrderId,
  getLatestShareId,
  getTrackedShare,
  purgeEphemeralMediaCache,
  setAccessToken,
  captureSessionContinuity,
  privacyRequestForCurrentSession,
  createIdempotencyKey,
} from '../../services/api';
import { listPrivacyRequests, submitPrivacyForSelf, type PrivacyAction, type PrivacyCase } from '../../services/real-privacy-rights';
import { exchangePlatformSession, isXhsOrderId, requestXhsCustomPayment } from '../../utils/xhs-platform';

const currentOrder = ref<Order | null>(null);
const routedOrderId = ref<string | null>(null);
const orderBusy = ref(false);
const canPay = ref(false);
const orderMessage = ref('');
let orderPageVisible = false;
let orderEpoch = 0;
let orderRun: object | null = null;
const shareRevoked = ref(false);
const rightsCase = ref<RightsCase | null>(null);
const rightsPending = ref(false);
const privacyCases = ref<PrivacyCase[]>([]);
const privacyMessage = ref('');
let privacyEpoch = 0;
let privacyIntent: { owner: string; action: PrivacyAction; key: string } | null = null;

onLoad((options) => {
  if (!IS_SANDBOX_MODE && getCurrentPlatformChannel() === 'mp-xhs' && isXhsOrderId(options?.order_id)) {
    routedOrderId.value = options.order_id;
  }
});

onShow(() => {
  orderPageVisible = true;
  const tracked = getTrackedShare(getLatestShareId());
  shareRevoked.value = Boolean(tracked && tracked.status === 'revoked');
  if (routedOrderId.value) void handleQueryOrder();
});

function clearOrderView() {
  orderPageVisible = false;
  orderEpoch++;
  orderRun = null;
  orderBusy.value = false;
  currentOrder.value = null;
  canPay.value = false;
  orderMessage.value = '';
  privacyEpoch++;
  rightsCase.value = null;
  privacyCases.value = [];
  privacyMessage.value = '';
  purgeEphemeralMediaCache();
}

onHide(clearOrderView);
onUnload(() => {
  clearOrderView();
  routedOrderId.value = null;
});

async function fetchLiveOrder(orderId: string, isCurrent: () => boolean): Promise<Order> {
  const check = () => { if (!isCurrent()) throw new Error('ORDER_OPERATION_CANCELLED'); };
  check();
  let order;
  try {
    order = await apiClient.getOrder(orderId);
  } catch (error) {
    check();
    if (!(error instanceof Error) || !['MINI_PROGRAM_LOGIN_REQUIRED', 'API_HTTP_401'].includes(error.message)) throw error;
    const sameSession = captureSessionContinuity();
    const checkLogin = () => { check(); if (!sameSession()) throw new Error('ORDER_OPERATION_CANCELLED'); };
    const session = await exchangePlatformSession((request) => { checkLogin(); return apiClient.exchangeMiniProgramSession(request); });
    checkLogin();
    if (session?.platform !== 'mp-xhs') throw new Error('MINI_PROGRAM_LOGIN_REQUIRED');
    setAccessToken(session.access_token);
    order = await apiClient.getOrder(orderId);
  }
  check();
  if (order?.id !== orderId || order.currency !== 'CNY' ||
      !Number.isSafeInteger(order.amount_minor) || order.amount_minor < 0) {
    throw new Error('XHS_ORDER_RESPONSE_INVALID');
  }
  return order;
}

function displayOrder(order: Order, allowPayment: boolean) {
  const { xhs_custom_checkout: checkout, ...summary } = order;
  currentOrder.value = summary;
  canPay.value = allowPayment && order.state === 'awaiting-payment' && Boolean(checkout);
}

async function handleQueryOrder() {
  const orderId = routedOrderId.value;
  if (!orderPageVisible || orderBusy.value || (!IS_SANDBOX_MODE && !orderId)) return;
  const epoch = orderEpoch, run = {};
  orderRun = run;
  const current = () => orderPageVisible && epoch === orderEpoch && orderRun === run && routedOrderId.value === orderId;
  orderBusy.value = true;
  orderMessage.value = '';
  try {
    const order = orderId ? await fetchLiveOrder(orderId, current) : await apiClient.getOrder(getLatestOrderId());
    if (current()) displayOrder(order, Boolean(orderId));
  } catch {
    if (current()) {
      currentOrder.value = null;
      canPay.value = false;
      orderMessage.value = '暂时无法查询订单';
    }
  } finally {
    if (orderRun === run) { orderRun = null; orderBusy.value = false; }
  }
}

async function handlePayOrder() {
  const orderId = routedOrderId.value;
  if (!orderPageVisible || IS_SANDBOX_MODE || !orderId || !canPay.value || orderBusy.value) return;
  const epoch = orderEpoch, run = {};
  orderRun = run;
  const current = () => orderPageVisible && epoch === orderEpoch && orderRun === run && routedOrderId.value === orderId;
  orderBusy.value = true;
  canPay.value = false;
  orderMessage.value = '';
  let cashierRequested = false;
  try {
    const order = await fetchLiveOrder(orderId, current);
    if (!current()) return;
    if (order.state !== 'awaiting-payment') {
      displayOrder(order, false);
      return;
    }
    const outcome = await requestXhsCustomPayment(order);
    cashierRequested = true;
    if (!current()) return;
    const reconciled = await fetchLiveOrder(orderId, current);
    if (current()) {
      displayOrder(reconciled, outcome === 'cancelled');
      if (reconciled.state === 'awaiting-payment') {
        orderMessage.value = outcome === 'cancelled' ? '支付已取消' : '订单状态待确认，请稍后刷新';
      }
    }
  } catch {
    if (current()) {
      orderMessage.value = cashierRequested ? '订单状态待确认，请稍后刷新' : '暂时无法继续支付，请刷新订单';
    }
  } finally {
    if (orderRun === run) { orderRun = null; orderBusy.value = false; }
  }
}

async function handleRevokeShare() {
  if (!IS_SANDBOX_MODE) {
    uni.showToast({ title: '当前版本暂未开放分享', icon: 'none' });
    return;
  }
  try {
    await apiClient.revokeShare(getLatestShareId());
    shareRevoked.value = true;
    uni.showToast({ title: '分享链接已撤销', icon: 'success' });
  } catch {
    uni.showToast({ title: '暂时无法撤销分享链接', icon: 'none' });
  }
}

async function handleSubmitDeletion(type: 'delete' | 'withdraw-consent') {
  if (rightsPending.value) return;
  if (!IS_SANDBOX_MODE) return handleLivePrivacy(type === 'delete' ? 'delete' : 'withdraw');
  rightsPending.value = true;
  rightsCase.value = null;
  purgeEphemeralMediaCache();
  const channel = getCurrentPlatformChannel();
  try {
    rightsCase.value = await apiClient.submitRightsRequest({
      type,
      scope: {
        include_raw_media: true,
        include_derived_assets: true,
        include_vendor_print_copies: true,
        channel,
      },
      verification_method: `${channel}-session-bound`,
      reason: '用户主动在小程序端发起隐私权利请求',
    });
    uni.showToast({ title: '权利申请已提交', icon: 'success' });
  } catch {
    uni.showToast({ title: '提交失败，请稍后重试', icon: 'none' });
  } finally {
    rightsPending.value = false;
  }
}

function privacyStatus(status: string): string {
  const names: Record<string, string> = { propagation_pending: '传播处理中', review_pending: '待复核',
    awaiting_second_review: '待第二人复核', escalated: '已升级处理', completed: '已完成', denied: '已拒绝' };
  return names[status] ?? status;
}

async function handleLivePrivacy(action: PrivacyAction) {
  rightsPending.value = true;
  const epoch = privacyEpoch;
  const current = () => orderPageVisible && epoch === privacyEpoch;
  privacyCases.value = []; privacyMessage.value = '';
  try {
    const request = privacyRequestForCurrentSession();
    const identity = await request('/v1/session', { method: 'GET' }) as { session: { actorId: string; tenantId: string } };
    if (!current()) return;
    const owner = JSON.stringify([identity.session.tenantId, identity.session.actorId]);
    if (privacyIntent && privacyIntent.owner !== owner) privacyIntent = null;
    if (privacyIntent && privacyIntent.action !== action) throw new Error('PRIVACY_PREVIOUS_REQUEST_UNRESOLVED');
    const confirmed = await new Promise<boolean>((resolve, reject) => uni.showModal({ title: '确认隐私权利请求',
      content: action === 'delete' ? '提交将撤回你当前的同意并申请删除本人数据。下游清理和双人复核尚需处理，是否继续？'
        : '提交将撤回你当前的同意，后续照片处理将停止。下游传播及复核状态请查看工单，是否继续？',
      success: result => resolve(result.confirm === true), fail: reject }));
    if (!confirmed || !current()) return;
    if (!privacyIntent) privacyIntent = { owner, action, key: createIdempotencyKey('privacy') };
    const result = await submitPrivacyForSelf(request, action, privacyIntent.key, current);
    if (!current()) return;
    privacyCases.value = [result]; privacyIntent = null;
    purgeEphemeralMediaCache();
    privacyMessage.value = result.status === 'completed' ? '工单已完成，请查看回执。' : '请求已提交，下游传播和复核尚未完成。';
  } catch (error) {
    if (current()) { privacyCases.value = []; privacyMessage.value = error instanceof Error && error.message === 'PRIVACY_PREVIOUS_REQUEST_UNRESOLVED'
      ? '上一请求结果待确认，请刷新工单或重试原请求。' : '暂未确认处理结果。请确认已登录，刷新工单或重试同一请求。'; }
  } finally { rightsPending.value = false; }
}

async function handleQueryPrivacy() {
  if (IS_SANDBOX_MODE || rightsPending.value) return;
  rightsPending.value = true;
  const epoch = privacyEpoch;
  const current = () => orderPageVisible && epoch === privacyEpoch;
  privacyCases.value = []; privacyMessage.value = '';
  try {
    const result = await listPrivacyRequests(privacyRequestForCurrentSession(), current);
    if (!current()) return;
    privacyCases.value = result;
    if (privacyIntent && result.some(item => item.requestId === privacyIntent?.key && item.requestType === privacyIntent?.action)) privacyIntent = null;
    privacyMessage.value = result.length ? '已读取服务端工单；尚未完成的工单仍需传播或复核。' : '本次查询未返回工单；不代表未确认的请求已撤销。';
  } catch {
    if (current()) { privacyCases.value = []; privacyMessage.value = '暂时无法查询，请确认已登录后重试。'; }
  } finally { rightsPending.value = false; }
}
</script>

<style scoped lang="scss">
.page-container {
  padding: 24rpx;
}

.section-title {
  font-size: 30rpx;
  font-weight: 700;
  margin-bottom: 12rpx;
  color: #1f1f24;
}

.card-desc {
  font-size: 24rpx;
  color: #666666;
  display: block;
  margin-bottom: 20rpx;
}

.order-box,
.receipt-box {
  background-color: #f8f8fa;
  border-radius: 16rpx;
  padding: 20rpx;
  margin: 16rpx 0;
  display: flex;
  flex-direction: column;
  gap: 8rpx;
}

.order-line,
.receipt-line {
  font-size: 24rpx;
  color: #333333;
  word-break: break-all;
}

.rights-actions {
  display: flex;
  flex-direction: column;
  gap: 16rpx;
}

.btn-secondary {
  background-color: #fff0f3;
  color: #ff2442;
  border: 1rpx solid #ff2442;
  border-radius: 999rpx;
  font-size: 26rpx;
  font-weight: 600;
}

.btn-danger {
  background-color: #ff2442;
  color: #ffffff;
  border-radius: 999rpx;
  font-size: 26rpx;
  font-weight: 600;
}

.btn-outline {
  background-color: #ffffff;
  color: #333333;
  border: 1rpx solid #cccccc;
  border-radius: 999rpx;
  font-size: 26rpx;
}
</style>
