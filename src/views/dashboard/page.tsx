import type { FC } from "hono/jsx";

const DashboardPage: FC = () => {
	return (
		<html lang="zh-CN">
			<head>
				<meta charset="UTF-8" />
				<meta name="viewport" content="width=device-width, initial-scale=1.0" />
				<title>PasteGuard-ZH 脱敏引擎看板</title>
				<link rel="icon" type="image/svg+xml" href="/favicon.svg" />
				<link rel="stylesheet" href="/dashboard/tailwind.css" />
				<style
					// biome-ignore lint/security/noDangerouslySetInnerHtml: Custom CSS
					dangerouslySetInnerHTML={{
						__html: `
							:root {
								/* Brand Colors */
								--color-accent: #b45309;
								--color-accent-hover: #92400e;
								--color-accent-light: #d97706;
								--color-accent-bg: #fef3c7;
								--color-accent-bg-subtle: #fffbeb;

								/* Background Colors (Stone) */
								--color-bg-page: #fafaf9;
								--color-bg-surface: #ffffff;
								--color-bg-elevated: #f5f5f4;
								--color-border: #e7e5e4;
								--color-border-subtle: #f5f5f4;

								/* Text Colors (Stone) */
								--color-text-primary: #1c1917;
								--color-text-secondary: #44403c;
								--color-text-muted: #57534e;
								--color-text-subtle: #78716c;

								/* Semantic Colors */
								--color-success: #16a34a;
								--color-success-bg: #dcfce7;
								--color-error: #dc2626;
								--color-error-bg: #fee2e2;
								--color-info: #2563eb;
								--color-info-bg: #dbeafe;
								--color-teal: #0d9488;
								--color-anthropic: #d97706;

								/* Code Block Colors */
								--color-code-bg: #1c1917;
								--color-code-header: #292524;
								--color-code-text: #e7e5e4;
								--color-code-muted: #a8a29e;

								/* Typography */
								--font-sans: system-ui, -apple-system, BlinkMacSystemFont, 'PingFang SC', 'Microsoft YaHei', 'Segoe UI', sans-serif;
								--font-mono: ui-monospace, SFMono-Regular, 'SF Mono', Menlo, monospace;
								--tracking-tight: -0.02em;

								/* Border Radius Scale */
								--radius-sm: 6px;
								--radius-md: 8px;
								--radius-lg: 12px;
								--radius-xl: 16px;

								/* Shadow Scale */
								--shadow-sm: 0 1px 2px rgba(0, 0, 0, 0.05);
								--shadow-md: 0 4px 6px -1px rgba(0, 0, 0, 0.07), 0 2px 4px -1px rgba(0, 0, 0, 0.04);
								--shadow-lg: 0 10px 15px -3px rgba(0, 0, 0, 0.08), 0 4px 6px -2px rgba(0, 0, 0, 0.04);

								/* Motion */
								--duration-fast: 150ms;
								--duration-normal: 200ms;
								--ease-out: cubic-bezier(0, 0, 0.2, 1);
							}

							* { box-sizing: border-box; }

							body {
								font-family: var(--font-sans);
								background: var(--color-bg-page);
								color: var(--color-text-primary);
								line-height: 1.6;
							}

							.font-mono { font-family: var(--font-mono); }

							/* Background utilities */
							.bg-page { background: var(--color-bg-page); }
							.bg-surface { background: var(--color-bg-surface); }
							.bg-elevated { background: var(--color-bg-elevated); }
							.bg-detail { background: var(--color-bg-page); }
							.bg-accent { background: var(--color-accent); }
							.bg-accent-bg { background: var(--color-accent-bg); }
							.bg-accent\\/10 { background: rgba(180, 83, 9, 0.1); }
							.bg-info { background: var(--color-info); }
							.bg-info\\/10 { background: rgba(37, 99, 235, 0.1); }
							.bg-success { background: var(--color-success); }
							.bg-success\\/10 { background: rgba(22, 163, 74, 0.1); }
							.bg-teal { background: var(--color-teal); }
							.bg-teal\\/10 { background: rgba(13, 148, 136, 0.1); }
							.bg-anthropic { background: var(--color-anthropic); }
							.bg-anthropic\\/10 { background: rgba(217, 119, 6, 0.1); }
							.bg-error { background: var(--color-error); }
							.bg-error\\/10 { background: rgba(220, 38, 38, 0.1); }

							/* Border utilities */
							.border-border { border-color: var(--color-border); }
							.border-border-subtle { border-color: var(--color-border-subtle); }
							.border-accent\\/20 { border-color: rgba(180, 83, 9, 0.2); }
							.border-success\\/20 { border-color: rgba(22, 163, 74, 0.2); }
							.border-error\\/20 { border-color: rgba(220, 38, 38, 0.2); }

							/* Text utilities */
							.text-text-primary { color: var(--color-text-primary); }
							.text-text-secondary { color: var(--color-text-secondary); }
							.text-text-muted { color: var(--color-text-muted); }
							.text-accent { color: var(--color-accent); }
							.text-info { color: var(--color-info); }
							.text-success { color: var(--color-success); }
							.text-teal { color: var(--color-teal); }
							.text-anthropic { color: var(--color-anthropic); }
							.text-error { color: var(--color-error); }

							/* Border radius */
							.rounded-sm { border-radius: var(--radius-sm); }
							.rounded-md { border-radius: var(--radius-md); }
							.rounded-lg { border-radius: var(--radius-lg); }
							.rounded-xl { border-radius: var(--radius-xl); }

							/* Shadows */
							.shadow-sm { box-shadow: var(--shadow-sm); }
							.shadow-md { box-shadow: var(--shadow-md); }

							/* Animations */
							@keyframes pulse {
								0%, 100% { opacity: 1; box-shadow: 0 0 0 0 rgba(22, 163, 74, 0.3); }
								50% { opacity: 0.8; box-shadow: 0 0 0 4px rgba(22, 163, 74, 0); }
							}
							@keyframes spin {
								to { transform: rotate(360deg); }
							}
							@keyframes fadeIn {
								from { opacity: 0; transform: translateY(6px); }
								to { opacity: 1; transform: translateY(0); }
							}
							@keyframes slideDown {
								from { opacity: 0; transform: translateY(-8px); }
								to { opacity: 1; transform: translateY(0); }
							}
							@keyframes pulseBar {
								0%, 100% { opacity: 0.3; }
								50% { opacity: 1; }
							}
							.animate-pulse-dot { animation: pulse 2s ease-in-out infinite; }
							.animate-spin { animation: spin 0.8s linear infinite; }
							.animate-fade-in { animation: fadeIn 0.35s var(--ease-out) backwards; }
							.animate-slide-down { animation: slideDown 0.25s var(--ease-out); }

							/* Brand signature: Redaction Bar Loader */
							.loader-bars {
								display: flex;
								flex-direction: column;
								gap: 6px;
							}
							.loader-bar {
								height: 6px;
								border-radius: 3px;
								background: var(--color-accent);
								animation: pulseBar 1.5s ease-in-out infinite;
							}
							.loader-bar:nth-child(1) { width: 60px; animation-delay: 0s; }
							.loader-bar:nth-child(2) { width: 45px; animation-delay: 0.15s; }
							.loader-bar:nth-child(3) { width: 52px; animation-delay: 0.3s; }

							/* Route mode visibility */
							.route-only { display: none; }
							[data-mode="route"] .route-only { display: block; }

							/* Transitions */
							.transition-all {
								transition: all var(--duration-fast) var(--ease-out);
							}
							.transition-colors {
								transition: background-color var(--duration-fast) var(--ease-out),
								            border-color var(--duration-fast) var(--ease-out),
								            color var(--duration-fast) var(--ease-out);
							}
							.transition-transform {
								transition: transform var(--duration-fast) var(--ease-out);
							}

							/* Card hover effect */
							.card-hover:hover {
								box-shadow: var(--shadow-md);
								transform: translateY(-2px);
								border-color: #d3ab8c; /* fallback for browsers without color-mix */
								border-color: color-mix(in srgb, var(--color-accent) 40%, var(--color-border));
							}

							@media (max-width: 960px) {
								#stats-grid {
									grid-template-columns: repeat(2, minmax(0, 1fr)) !important;
								}
							}
						`,
					}}
				/>
			</head>
			<body class="bg-page text-text-primary min-h-screen font-sans antialiased leading-relaxed">
				<div class="max-w-[1320px] mx-auto p-8 px-6">
					<Header />
					<div id="stats-error" class="hidden" role="alert" />
					<StatsGrid />
					<Charts />
					<LogsSection />
				</div>
				<ClientScript />
			</body>
		</html>
	);
};

const Header: FC = () => (
	<header class="flex justify-between items-center mb-10 gap-3 flex-wrap">
		<div class="flex items-center gap-3">
			<svg class="w-9 h-9" viewBox="0 0 64 64" fill="none" xmlns="http://www.w3.org/2000/svg">
				<path d="M32 6C20 6 12 12 12 12v20c0 12 8 22 20 26 12-4 20-14 20-26V12s-8-6-20-6z" stroke="var(--color-accent)" stroke-width="3" fill="none" stroke-linecap="round" stroke-linejoin="round"/>
				<rect x="22" y="24" width="20" height="4" rx="2" fill="var(--color-accent)"/>
				<rect x="22" y="32" width="14" height="4" rx="2" fill="var(--color-accent)" opacity="0.6"/>
				<rect x="22" y="40" width="17" height="4" rx="2" fill="var(--color-accent)" opacity="0.3"/>
			</svg>
			<div class="text-xl font-bold text-text-primary" style="letter-spacing: var(--tracking-tight)">
				Paste<span class="text-accent">Guard-ZH</span>
			</div>
		</div>
		<div class="flex items-center gap-3">
			<a href="/dashboard/privacy" data-i18n="privacyPolicy" class="text-sm font-medium text-accent underline">隐私策略</a>
			<button
				type="button"
				id="lang-toggle"
				onclick="toggleLang()"
				class="px-2.5 py-1 bg-surface border border-border rounded-md font-mono text-xs text-text-secondary cursor-pointer hover:bg-elevated transition-colors shadow-sm"
				title="切换中文 / English"
			>
				EN
			</button>
			<span
				id="mode-badge"
				class="inline-flex items-center px-3 py-1.5 rounded-md font-mono text-[0.7rem] font-medium tracking-wide uppercase bg-elevated text-text-muted"
			>
				—
			</span>
			<div class="flex items-center gap-2 px-3 py-1.5 bg-surface border border-border rounded-full text-xs text-text-secondary shadow-sm">
				<div id="live-dot" class="w-[7px] h-[7px] bg-success rounded-full animate-pulse-dot" />
				<span id="live-text" data-i18n="live">实时监控</span>
			</div>
		</div>
	</header>
);

const StatsGrid: FC = () => (
	<div
		id="stats-grid"
		class="grid grid-cols-6 gap-4 mb-8 [&[data-mode='route']]:grid-cols-8"
	>
		<StatCard label="请求总数" labelI18n="totalRequests" valueId="total-requests" />
		<StatCard
			id="pii-card"
			label="已脱敏请求"
			labelId="pii-label"
			valueId="pii-requests"
			accent="accent"
		/>
		<StatCard label="API 接口" labelI18n="apiRequests" valueId="api-requests" accent="accent" />
		<StatCard label="浏览器扩展" labelI18n="extension" valueId="browser-extension-requests" accent="teal" />
		<StatCard label="平均扫描耗时" labelI18n="avgScan" valueId="avg-scan" accent="teal" />
		<StatCard label="近 1 小时请求" labelI18n="requestsHour" valueId="requests-hour" />
		<StatCard
			id="proxy-card"
			label="云端代理"
			labelI18n="proxy"
			valueId="proxy-requests"
			accent="info"
			routeOnly
		/>
		<StatCard
			id="local-card"
			label="本地模型"
			labelI18n="local"
			valueId="local-requests"
			accent="success"
			routeOnly
		/>
	</div>
);

const StatCard: FC<{
	id?: string;
	label: string;
	labelId?: string;
	labelI18n?: string;
	valueId: string;
	accent?: "accent" | "info" | "success" | "teal";
	routeOnly?: boolean;
}> = ({ id, label, labelId, labelI18n, valueId, accent, routeOnly }) => {
	const accentClass = accent
		? {
				accent: "text-accent",
				info: "text-info",
				success: "text-success",
				teal: "text-teal",
			}[accent]
		: "";

	return (
		<div
			id={id}
			class={`bg-surface border border-border-subtle rounded-xl p-5 shadow-sm transition-all card-hover animate-fade-in ${routeOnly ? "route-only" : ""}`}
		>
			<div
				id={labelId}
				data-i18n={labelI18n}
				class="text-[0.7rem] font-medium uppercase tracking-widest text-text-muted mb-2"
			>
				{label}
			</div>
			<div
				id={valueId}
				class={`text-3xl font-bold tabular-nums ${accentClass}`}
				style="letter-spacing: var(--tracking-tight)"
			>
				—
			</div>
		</div>
	);
};

const Charts: FC = () => (
	<div id="charts-grid" class="grid grid-cols-1 gap-4 mb-8 [&[data-mode='route']]:grid-cols-2">
		<div
			id="provider-chart"
			class="route-only bg-surface border border-border-subtle rounded-xl p-6 shadow-sm animate-fade-in"
		>
			<div
				data-i18n="providerDistribution"
				class="text-[0.8rem] font-semibold text-text-secondary mb-5 uppercase tracking-wide"
			>
				通道分布
			</div>
			<div
				id="provider-split"
				class="flex h-10 rounded-md overflow-hidden bg-elevated"
			>
				<div class="flex items-center justify-center font-mono text-[0.7rem] font-medium text-white bg-info min-w-[48px] transition-all w-1/2">
					50%
				</div>
				<div class="flex items-center justify-center font-mono text-[0.7rem] font-medium text-white bg-success min-w-[48px] transition-all w-1/2">
					50%
				</div>
			</div>
			<div class="flex gap-6 mt-4">
				<div class="flex items-center gap-2 text-xs text-text-secondary">
					<div class="w-2.5 h-2.5 rounded-sm bg-info" />
					<span data-i18n="upstream">上游云端</span>
				</div>
				<div class="flex items-center gap-2 text-xs text-text-secondary">
					<div class="w-2.5 h-2.5 rounded-sm bg-success" />
					<span data-i18n="local">本地模型</span>
				</div>
			</div>
		</div>
		<div
			id="entity-chart-card"
			class="bg-surface border border-border-subtle rounded-xl p-6 shadow-sm animate-fade-in"
		>
			<div
				data-i18n="entityTypesDetected"
				class="text-[0.8rem] font-semibold text-text-secondary mb-5 uppercase tracking-wide"
			>
				敏感类型命中分布
			</div>
			<div id="entity-chart" class="flex flex-col gap-2.5">
				<div class="flex flex-col items-center py-10 gap-3">
					<div class="loader-bars" style="opacity: 0.3">
						<div class="loader-bar" style="animation: none" />
						<div class="loader-bar" style="animation: none" />
						<div class="loader-bar" style="animation: none" />
					</div>
					<div data-i18n="noPiiYet" class="text-sm text-text-muted">暂未检测到敏感信息</div>
				</div>
			</div>
		</div>
	</div>
);

const LogsSection: FC = () => (
	<>
		<div
			data-i18n="recentRequests"
			class="text-[0.8rem] font-semibold text-text-secondary mb-4 uppercase tracking-wide"
		>
			最近请求记录
		</div>
		<div class="bg-surface border border-border-subtle rounded-xl shadow-sm overflow-hidden animate-fade-in">
			<div class="overflow-x-auto">
				<table class="w-full min-w-[700px] border-collapse">
					<thead>
						<tr>
							<th data-i18n="colTime" class="bg-elevated font-mono text-[0.65rem] font-medium uppercase tracking-widest text-text-muted px-4 py-3.5 text-left border-b border-border sticky top-0">
								时间
							</th>
							<th data-i18n="colSource" class="bg-elevated font-mono text-[0.65rem] font-medium uppercase tracking-widest text-text-muted px-4 py-3.5 text-left border-b border-border sticky top-0">
								来源
							</th>
							<th data-i18n="colStatus" class="bg-elevated font-mono text-[0.65rem] font-medium uppercase tracking-widest text-text-muted px-4 py-3.5 text-left border-b border-border sticky top-0">
								状态
							</th>
							<th data-i18n="colModel" class="bg-elevated font-mono text-[0.65rem] font-medium uppercase tracking-widest text-text-muted px-4 py-3.5 text-left border-b border-border sticky top-0">
								模型
							</th>
							<th data-i18n="colPii" class="bg-elevated font-mono text-[0.65rem] font-medium uppercase tracking-widest text-text-muted px-4 py-3.5 text-left border-b border-border sticky top-0">
								命中敏感类型
							</th>
							<th data-i18n="colSecrets" class="bg-elevated font-mono text-[0.65rem] font-medium uppercase tracking-widest text-text-muted px-4 py-3.5 text-left border-b border-border sticky top-0">
								密钥检测
							</th>
							<th data-i18n="colScanTime" class="bg-elevated font-mono text-[0.65rem] font-medium uppercase tracking-widest text-text-muted px-4 py-3.5 text-left border-b border-border sticky top-0">
								扫描耗时
							</th>
						</tr>
					</thead>
					<tbody id="logs-body">
						<tr>
							<td colSpan={7}>
								<div class="flex flex-col justify-center items-center p-10 gap-3">
									<div class="loader-bars">
										<div class="loader-bar" />
										<div class="loader-bar" />
										<div class="loader-bar" />
									</div>
									<span data-i18n="loadingRequests" class="text-text-muted text-sm">正在加载请求记录…</span>
								</div>
							</td>
						</tr>
					</tbody>
				</table>
			</div>
		</div>
	</>
);

const ClientScript: FC = () => (
	<script
		// biome-ignore lint/security/noDangerouslySetInnerHtml: Client-side JS
		dangerouslySetInnerHTML={{
			__html: `
const I18N = {
  zh: {
    pageTitle: 'PasteGuard-ZH 脱敏引擎看板',
    toggleBtn: 'EN',
    privacyPolicy: '隐私策略',
    live: '实时监控',
    liveError: '连接异常',
    modeMask: '脱敏模式 (MASK)',
    modeRoute: '路由模式 (ROUTE)',
    totalRequests: '请求总数',
    masked: '已脱敏请求',
    routedLocal: '本地路由',
    apiRequests: 'API 接口',
    extension: '浏览器扩展',
    avgScan: '平均扫描耗时',
    requestsHour: '近 1 小时请求',
    proxy: '云端代理',
    local: '本地模型',
    upstream: '上游云端',
    providerDistribution: '通道分布',
    entityTypesDetected: '敏感类型命中分布',
    noPiiYet: '暂未检测到敏感信息',
    recentRequests: '最近请求记录',
    colTime: '时间',
    colSource: '来源',
    colStatus: '状态',
    colModel: '模型',
    colPii: '命中敏感类型',
    colSecrets: '密钥检测',
    colScanTime: '扫描耗时',
    loadingRequests: '正在加载请求记录…',
    noRequestsYet: '暂无请求记录',
    loadStatsFailed: '统计指标加载失败，等待重试（HTTP ',
    loadLogsFailed: '日志加载失败，等待重试（HTTP ',
    statusOk: '正常',
    browserExtension: '浏览器扩展',
    secretDetected: '已检测',
    noPiiInRequest: '本次请求未检测到敏感信息或密钥',
    maskedContentNotLogged: '已关闭脱敏正文留存（仅记录脱敏类别与统计指标）',
    noEntitiesDetected: '未检测到敏感实体',
    instanceOne: '次',
    instanceMany: '次',
  },
  en: {
    pageTitle: 'PasteGuard-ZH Dashboard',
    toggleBtn: '中文',
    privacyPolicy: 'Privacy policy',
    live: 'Live',
    liveError: 'Offline',
    modeMask: 'MASK',
    modeRoute: 'ROUTE',
    totalRequests: 'Total Requests',
    masked: 'Masked',
    routedLocal: 'Routed Local',
    apiRequests: 'API Requests',
    extension: 'Extension',
    avgScan: 'Avg PII Scan',
    requestsHour: 'Requests/Hour',
    proxy: 'Proxy',
    local: 'Local',
    upstream: 'Upstream',
    providerDistribution: 'Provider Distribution',
    entityTypesDetected: 'Entity Types Detected',
    noPiiYet: 'No PII detected yet',
    recentRequests: 'Recent Requests',
    colTime: 'Time',
    colSource: 'Source',
    colStatus: 'Status',
    colModel: 'Model',
    colPii: 'PII Entities',
    colSecrets: 'Secrets',
    colScanTime: 'Scan Time',
    loadingRequests: 'Loading requests...',
    noRequestsYet: 'No requests yet',
    loadStatsFailed: 'Failed to load stats (HTTP ',
    loadLogsFailed: 'Failed to load logs (HTTP ',
    statusOk: 'OK',
    browserExtension: 'Browser Extension',
    secretDetected: 'DETECTED',
    noPiiInRequest: 'No PII or secrets detected in this request',
    maskedContentNotLogged: 'Masked content not logged',
    noEntitiesDetected: 'No entities detected',
    instanceOne: 'instance',
    instanceMany: 'instances',
  },
};

const ENTITY_LABELS_ZH = {
  PERSON: '个人姓名',
  LOCATION: '地点/地址',
  EMAIL_ADDRESS: '电子邮箱',
  PHONE_NUMBER: '手机/电话',
  CREDIT_CARD: '银行卡号',
  IBAN_CODE: '国际银行账号',
  IP_ADDRESS: 'IP 地址',
  VAT_CODE: 'VAT 税号',
  CN_RESIDENT_ID: '身份证号',
  CN_USCC: '18 位统一信用代码',
  BANK_ACCOUNT: '对公/银行账号',
  COST_FLOOR: 'BOM成本/进价/底价',
  SALARY: '员工薪资/奖金',
  COMMON_SECRET: '通用密钥/口令',
  UNLISTED_ORG: '未收录企业全称',
  STORE_NAME: '电商店铺名',
  CN_LANDLINE: '固定电话/传真',
  CN_ADDRESS: '中文详细厂址/地址',
  STRICT_PRICE: '公开售价/单据金额',
  STRICT_PROFIT: '毛利率/经营比率',
  CUSTOMER_NAME: '客户名称(词表)',
  SUPPLIER_NAME: '供应商名称(词表)',
  ORG_NAME: '组织名称(词表)',
  PERSON_NAME: '人员姓名(词表)',
  PROJECT_NAME: '项目名称(词表)',
  CUSTOMER_ID: '客户编码(词表)',
  OPENSSH_PRIVATE_KEY: 'OpenSSH 私钥',
  PEM_PRIVATE_KEY: 'PEM 私钥',
  API_KEY_SK: 'API Secret Key',
  API_KEY_AWS: 'AWS 访问密钥',
  API_KEY_GITHUB: 'GitHub Token',
  JWT_TOKEN: 'JWT 令牌',
  BEARER_TOKEN: 'Bearer 凭据',
  ENV_PASSWORD: '环境变量密码',
  ENV_SECRET: '环境变量密钥',
  CONNECTION_STRING: '数据库连接串',
};

function readStoredLang() {
  try {
    const v = localStorage.getItem('pasteguard_dash_lang');
    return v === 'en' ? 'en' : 'zh';
  } catch {
    return 'zh';
  }
}

function saveStoredLang(lang) {
  try {
    localStorage.setItem('pasteguard_dash_lang', lang);
  } catch {
    // Ignore storage errors inside restricted iframes
  }
}

let currentLang = readStoredLang();
let currentMode = null;
let expandedRowId = null;
let lastStats = null;
let lastLogs = null;
let statsLoadErrorStatus = null;
let logsLoadErrorStatus = null;

function t(key) {
  return (I18N[currentLang] && I18N[currentLang][key]) || I18N.zh[key] || key;
}

function formatEntityLabel(code) {
  const raw = String(code || '').trim();
  if (!raw) return '';
  if (currentLang === 'zh' && ENTITY_LABELS_ZH[raw]) {
    return ENTITY_LABELS_ZH[raw];
  }
  return raw;
}

function setLiveStatus(ok) {
  const dot = document.getElementById('live-dot');
  const textEl = document.getElementById('live-text');
  if (dot) {
    dot.className = ok
      ? 'w-[7px] h-[7px] bg-success rounded-full animate-pulse-dot'
      : 'w-[7px] h-[7px] bg-error rounded-full';
  }
  if (textEl) {
    textEl.setAttribute('data-i18n', ok ? 'live' : 'liveError');
    textEl.textContent = ok ? t('live') : t('liveError');
  }
}

function applyStaticLang() {
  document.documentElement.lang = currentLang === 'zh' ? 'zh-CN' : 'en';
  document.title = t('pageTitle');
  const toggleBtn = document.getElementById('lang-toggle');
  if (toggleBtn) toggleBtn.textContent = t('toggleBtn');
  document.querySelectorAll('[data-i18n]').forEach(el => {
    const key = el.getAttribute('data-i18n');
    if (key) el.textContent = t(key);
  });
}

function toggleLang() {
  currentLang = currentLang === 'zh' ? 'en' : 'zh';
  saveStoredLang(currentLang);
  applyStaticLang();
  if (statsLoadErrorStatus !== null) {
    renderStatsError(statsLoadErrorStatus);
  }
  if (lastStats) renderStats(lastStats);
  if (logsLoadErrorStatus !== null) {
    renderLogsError(logsLoadErrorStatus);
  } else if (lastLogs) {
    renderLogs(lastLogs);
  }
}
window.toggleLang = toggleLang;

function renderStats(data) {
  if (currentMode !== data.mode) {
    currentMode = data.mode;
    document.body.dataset.mode = data.mode;
    const statsGrid = document.getElementById('stats-grid');
    if (statsGrid) statsGrid.dataset.mode = data.mode;
    const chartsGrid = document.getElementById('charts-grid');
    if (chartsGrid) chartsGrid.dataset.mode = data.mode;
  }

  document.getElementById('total-requests').textContent = data.total_requests.toLocaleString();
  document.getElementById('api-requests').textContent = data.api_requests.toLocaleString();
  document.getElementById('browser-extension-requests').textContent = (data.browser_extension_requests || 0).toLocaleString();
  document.getElementById('avg-scan').textContent = data.avg_scan_time_ms + 'ms';
  document.getElementById('requests-hour').textContent = data.requests_last_hour.toLocaleString();

  const modeBadge = document.getElementById('mode-badge');
  modeBadge.textContent = data.mode === 'route' ? t('modeRoute') : t('modeMask');
  modeBadge.className = data.mode === 'route'
    ? 'inline-flex items-center px-3 py-1.5 rounded-md font-mono text-[0.7rem] font-medium tracking-wide uppercase bg-success/10 text-success border border-success/20'
    : 'inline-flex items-center px-3 py-1.5 rounded-md font-mono text-[0.7rem] font-medium tracking-wide uppercase bg-accent/10 text-accent border border-accent/20';

  const piiLabel = document.getElementById('pii-label');
  if (data.mode === 'mask') {
    piiLabel.textContent = t('masked');
    document.getElementById('pii-requests').textContent = data.pii_requests.toLocaleString() + ' (' + data.pii_percentage + '%)';
  } else {
    piiLabel.textContent = t('routedLocal');
    document.getElementById('pii-requests').textContent = data.local_requests.toLocaleString();
  }

  if (data.mode === 'route') {
    document.getElementById('proxy-requests').textContent = data.proxy_requests.toLocaleString();
    document.getElementById('local-requests').textContent = data.local_requests.toLocaleString();

    const total = data.proxy_requests + data.local_requests;
    const proxyPct = total > 0 ? Math.round((data.proxy_requests / total) * 100) : 50;
    const localPct = 100 - proxyPct;

    document.getElementById('provider-split').innerHTML =
      '<div class="flex items-center justify-center font-mono text-[0.7rem] font-medium text-white bg-info min-w-[48px] transition-all" style="width:' + Math.max(proxyPct, 10) + '%">' + proxyPct + '%</div>' +
      '<div class="flex items-center justify-center font-mono text-[0.7rem] font-medium text-white bg-success min-w-[48px] transition-all" style="width:' + Math.max(localPct, 10) + '%">' + localPct + '%</div>';
  }

  const chartEl = document.getElementById('entity-chart');
  if (data.entity_breakdown && data.entity_breakdown.length > 0) {
    const maxCount = Math.max(...data.entity_breakdown.map(e => e.count));
    chartEl.innerHTML = data.entity_breakdown.slice(0, 6).map(e => {
      const raw = escapeHtml(e.entity);
      const lbl = escapeHtml(formatEntityLabel(e.entity));
      return '<div class="grid grid-cols-[136px_1fr_44px] items-center gap-3">' +
        '<div class="text-xs text-text-secondary truncate" title="' + raw + '">' + lbl + '</div>' +
        '<div class="h-1.5 bg-elevated rounded-sm overflow-hidden">' +
          '<div class="h-full bg-accent rounded-sm transition-all" style="width:' + ((e.count / maxCount) * 100) + '%"></div>' +
        '</div>' +
        '<div class="font-mono text-[0.7rem] font-medium text-right text-text-primary">' + Number(e.count || 0).toLocaleString() + '</div>' +
      '</div>';
    }).join('');
  } else {
    chartEl.innerHTML = '<div class="flex flex-col items-center py-10 gap-3"><div class="loader-bars" style="opacity:0.3"><div class="loader-bar" style="animation:none"></div><div class="loader-bar" style="animation:none"></div><div class="loader-bar" style="animation:none"></div></div><div class="text-sm text-text-muted">' + escapeHtml(t('noPiiYet')) + '</div></div>';
  }
}

function renderStatsError(statusCode) {
  const el = document.getElementById('stats-error');
  if (!el) return;
  if (statusCode === null) {
    el.className = 'hidden';
    el.textContent = '';
    return;
  }
  const suffix = statusCode ? statusCode + ')' : 'ERR)';
  el.className = 'mb-4 px-4 py-3 rounded-lg bg-error/10 border border-error/20 text-error text-xs font-medium animate-slide-down';
  el.textContent = t('loadStatsFailed') + suffix;
}

async function fetchStats() {
  try {
    const res = await fetch('/dashboard/api/stats');
    if (!res.ok) {
      statsLoadErrorStatus = res.status;
      setLiveStatus(false);
      renderStatsError(res.status);
      return;
    }
    const data = await res.json();
    statsLoadErrorStatus = null;
    renderStatsError(null);
    lastStats = data;
    setLiveStatus(logsLoadErrorStatus === null);
    renderStats(data);
  } catch (err) {
    statsLoadErrorStatus = 0;
    setLiveStatus(false);
    renderStatsError(0);
    console.error('Failed to fetch stats:', err);
  }
}

function toggleRow(logId) {
  const wasExpanded = expandedRowId === logId;

  // Hide all detail rows and reset all arrows
  document.querySelectorAll('.detail-row-visible').forEach(el => {
    el.classList.remove('detail-row-visible');
    el.classList.add('hidden');
  });
  document.querySelectorAll('.log-row-expanded').forEach(el => el.classList.remove('log-row-expanded'));
  document.querySelectorAll('.arrow-icon').forEach(el => {
    el.classList.remove('rotate-90', 'bg-accent/10', 'text-accent');
    el.classList.add('bg-elevated', 'text-text-muted');
  });

  if (!wasExpanded) {
    const logRow = document.getElementById('log-' + logId);
    const detailRow = document.getElementById('detail-' + logId);
    const arrow = document.getElementById('arrow-' + logId);

    if (logRow && detailRow) {
      logRow.classList.add('log-row-expanded');
      detailRow.classList.remove('hidden');
      detailRow.classList.add('detail-row-visible');

      if (arrow) {
        arrow.classList.remove('bg-elevated', 'text-text-muted');
        arrow.classList.add('rotate-90', 'bg-accent/10', 'text-accent');
      }

      expandedRowId = logId;
    }
  } else {
    expandedRowId = null;
  }
}

function formatMaskedPreview(maskedContent, entities, secretsDetected) {
  if (maskedContent) {
    return escapeHtml(maskedContent)
      .replace(/\\[\\[([A-Za-z0-9_]+_[0-9a-zA-Z]+)\\]\\]/g, '<span class="bg-accent-bg text-accent px-1 py-0.5 rounded-sm font-medium">[[$1]]</span>')
      .replace(/\\[REDACTED_([A-Za-z0-9_]+)\\]/g, '<span class="bg-error/10 text-error px-1 py-0.5 rounded-sm font-medium">[REDACTED_$1]</span>');
  }
  if ((!entities || entities.length === 0) && !secretsDetected) {
    return '<span class="text-text-muted">' + escapeHtml(t('noPiiInRequest')) + '</span>';
  }
  return '<span class="text-text-muted">' + escapeHtml(t('maskedContentNotLogged')) + '</span>';
}

function renderEntityList(entities) {
  if (!entities || entities.length === 0) {
    return '<div class="text-sm text-text-muted p-3 bg-surface border border-dashed border-border rounded-lg text-center">' + escapeHtml(t('noEntitiesDetected')) + '</div>';
  }
  const counts = {};
  for (const e of entities) counts[e] = (counts[e] || 0) + 1;
  return '<div class="flex flex-col gap-1.5">' + Object.entries(counts).map(([type, count]) =>
    '<div class="flex items-center gap-2.5 text-xs p-2 px-3 bg-surface border border-border-subtle rounded-md">' +
      '<span class="font-mono text-[0.65rem] font-medium px-1.5 py-0.5 bg-accent/10 text-accent rounded-sm" title="' + escapeHtml(type) + '">' + escapeHtml(formatEntityLabel(type)) + '</span>' +
      '<span class="font-mono text-[0.7rem] text-text-primary flex-1">' + count + ' ' + escapeHtml(count === 1 ? t('instanceOne') : t('instanceMany')) + '</span>' +
    '</div>'
  ).join('') + '</div>';
}

function escapeHtml(value) {
  return String(value == null ? '' : value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatSourceLabel(source) {
  return source === 'browser_extension' ? t('browserExtension') : String(source || '').toUpperCase();
}

function formatLogTime(ts) {
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return escapeHtml(ts || '—');
  return d.toLocaleTimeString(currentLang === 'zh' ? 'zh-CN' : 'en-US');
}

function sourceBadgeClass(source) {
  if (source === 'openai') return 'bg-info/10 text-info';
  if (source === 'anthropic') return 'bg-anthropic/10 text-anthropic';
  if (source === 'codex') return 'bg-success/10 text-success';
  if (source === 'local') return 'bg-success/10 text-success';
  if (source === 'browser_extension') return 'bg-teal/10 text-teal';
  return 'bg-accent/10 text-accent';
}

function renderLogsError(statusCode) {
  const tbody = document.getElementById('logs-body');
  if (!tbody) return;
  const suffix = statusCode ? statusCode + ')' : 'ERR)';
  tbody.innerHTML = '<tr><td colspan="7"><div class="text-center py-10 text-error"><div class="text-sm font-medium">' + escapeHtml(t('loadLogsFailed') + suffix) + '</div></div></td></tr>';
}

function renderLogs(data) {
  const tbody = document.getElementById('logs-body');

  if (!data.logs || data.logs.length === 0) {
    tbody.innerHTML = '<tr><td colspan="7"><div class="text-center py-10 text-text-muted"><div class="text-2xl mb-3 opacity-40">📋</div><div class="text-sm">' + escapeHtml(t('noRequestsYet')) + '</div></div></td></tr>';
    return;
  }

  tbody.innerHTML = data.logs.map((log, index) => {
    const time = formatLogTime(log.timestamp);
    const entities = log.entities ? log.entities.split(',').map(e => e.trim()).filter(Boolean) : [];
    const secretsTypes = log.secrets_types ? log.secrets_types.split(',').map(s => s.trim()).filter(Boolean) : [];
    const secretsDetected = log.secrets_detected === 1;
    const isError = log.status_code && log.status_code >= 400;
    const source = log.source;
    const logId = Number.isFinite(Number(log.id)) ? Number(log.id) : index;
    const isExpanded = expandedRowId === logId;

    const statusBadge = isError
      ? '<span class="inline-flex items-center px-2 py-1 rounded-sm font-mono text-[0.6rem] font-medium uppercase tracking-wide bg-error/10 text-error">' + Number(log.status_code) + '</span>'
      : '<span class="inline-flex items-center px-2 py-1 rounded-sm font-mono text-[0.6rem] font-medium uppercase tracking-wide bg-success/10 text-success">' + escapeHtml(t('statusOk')) + '</span>';

    const sourceBadge = '<span class="inline-flex items-center px-2 py-1 rounded-sm font-mono text-[0.6rem] font-medium uppercase tracking-wide ' + sourceBadgeClass(source) + '">' + escapeHtml(formatSourceLabel(source)) + '</span>';

    const mainRow =
      '<tr id="log-' + logId + '" class="cursor-pointer transition-colors hover:bg-elevated ' + (isExpanded ? 'log-row-expanded bg-elevated' : '') + '" onclick="toggleRow(' + logId + ')">' +
        '<td class="text-sm px-4 py-3 border-b border-border-subtle align-middle">' +
          '<span id="arrow-' + logId + '" class="arrow-icon inline-flex items-center justify-center w-[18px] h-[18px] mr-2 rounded-sm bg-elevated text-text-muted text-[0.65rem] transition-transform ' + (isExpanded ? 'rotate-90 bg-accent/10 text-accent' : '') + '">▶</span>' +
          '<span class="font-mono text-[0.7rem] text-text-secondary">' + escapeHtml(time) + '</span>' +
        '</td>' +
        '<td class="text-sm px-4 py-3 border-b border-border-subtle align-middle">' + sourceBadge + '</td>' +
        '<td class="text-sm px-4 py-3 border-b border-border-subtle align-middle">' + statusBadge + '</td>' +
        '<td class="font-mono text-[0.7rem] text-text-secondary px-4 py-3 border-b border-border-subtle align-middle">' + escapeHtml(log.model) + '</td>' +
        '<td class="text-sm px-4 py-3 border-b border-border-subtle align-middle">' +
          (entities.length > 0
            ? '<div class="flex flex-wrap gap-1">' + entities.map(e => '<span class="text-xs px-1.5 py-0.5 bg-elevated border border-border rounded-sm text-text-secondary" title="' + escapeHtml(e) + '">' + escapeHtml(formatEntityLabel(e)) + '</span>').join('') + '</div>'
            : '<span class="text-text-muted">—</span>') +
        '</td>' +
        '<td class="text-sm px-4 py-3 border-b border-border-subtle align-middle">' +
          (secretsDetected
            ? '<div class="flex flex-wrap gap-1">' + (secretsTypes.length > 0 ? secretsTypes.map(s => '<span class="text-xs px-1.5 py-0.5 bg-error/10 border border-error/20 rounded-sm text-error" title="' + escapeHtml(s) + '">' + escapeHtml(formatEntityLabel(s)) + '</span>').join('') : '<span class="text-xs px-1.5 py-0.5 bg-error/10 border border-error/20 rounded-sm text-error">' + escapeHtml(t('secretDetected')) + '</span>') + '</div>'
            : '<span class="text-text-muted">—</span>') +
        '</td>' +
        '<td class="font-mono text-[0.7rem] text-teal px-4 py-3 border-b border-border-subtle align-middle">' + Number(log.scan_time_ms || 0) + 'ms</td>' +
      '</tr>';

    const detailContent = isError && log.error_message
      ? '<div class="font-mono text-xs leading-relaxed text-error bg-error/10 border border-error/20 rounded-lg p-3 whitespace-pre-wrap break-words">' + escapeHtml(log.error_message) + '</div>'
      : '<div class="font-mono text-xs leading-relaxed text-text-secondary bg-surface border border-border-subtle rounded-lg p-3 whitespace-pre-wrap break-words">' + formatMaskedPreview(log.masked_content, entities, secretsDetected) + '</div>';

    const detailRow =
      '<tr id="detail-' + logId + '" class="' + (isExpanded ? 'detail-row-visible' : 'hidden') + '">' +
        '<td colspan="7" class="p-0 bg-detail border-b border-border-subtle">' +
          '<div class="p-4 px-5 animate-slide-down">' + detailContent + '</div>' +
        '</td>' +
      '</tr>';

    return mainRow + detailRow;
  }).join('');
}

async function fetchLogs() {
  try {
    const res = await fetch('/dashboard/api/logs?limit=50');
    if (!res.ok) {
      logsLoadErrorStatus = res.status;
      setLiveStatus(false);
      renderLogsError(res.status);
      return;
    }
    const data = await res.json();
    logsLoadErrorStatus = null;
    lastLogs = data;
    setLiveStatus(statsLoadErrorStatus === null);
    renderLogs(data);
  } catch (err) {
    logsLoadErrorStatus = 0;
    setLiveStatus(false);
    renderLogsError(0);
    console.error('Failed to fetch logs:', err);
  }
}

applyStaticLang();
fetchStats();
fetchLogs();
setInterval(() => { fetchStats(); fetchLogs(); }, 5000);
			`,
		}}
	/>
);

export default DashboardPage;
