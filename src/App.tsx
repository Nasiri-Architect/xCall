// src/App.tsx
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useState } from 'react';
import { Server, FolderTree, BookOpen, Activity, ShieldCheck } from 'lucide-react';

type Tab = 'status' | 'api' | 'tree';

const FILE_TREE = `relayserver/
├── .github/workflows/release.yml
├── cmd/server/main.go
├── deploy/
│   ├── coturn/turnserver.conf
│   ├── Caddyfile
│   ├── gen-self-signed.sh
│   ├── install.sh
│   ├── nginx.conf
│   ├── relayserver.env.example
│   └── relayserver.service
├── docs/API.md
├── internal/
│   ├── auth/
│   │   ├── auth.go
│   │   └── auth_test.go
│   ├── config/config.go
│   ├── ratelimit/limiter.go
│   ├── server/
│   │   ├── blobs.go
│   │   ├── contacts.go
│   │   ├── http.go
│   │   ├── server.go
│   │   ├── server_test.go
│   │   ├── status.go
│   │   ├── sysinfo_linux.go
│   │   ├── sysinfo_other.go
│   │   ├── turn.go
│   │   └── ws.go
│   ├── status/
│   │   ├── embed.go
│   │   ├── status.html
│   │   └── fonts/
│   │       ├── vazirmatn-arabic-400-normal.woff2
│   │       ├── vazirmatn-arabic-700-normal.woff2
│   │       ├── vazirmatn-latin-400-normal.woff2
│   │       └── vazirmatn-latin-700-normal.woff2
│   └── store/
│       ├── store.go
│       └── store_test.go
├── scripts/test_call.go
├── .gitignore
├── CHANGELOG.md
├── go.mod
├── LICENSE
└── README.md`;

const HTTP_ENDPOINTS = [
  { method: 'POST', path: '/register', auth: 'بدون احراز هویت (Rate Limited)', desc: 'ثبت‌نام و دریافت کد ۶ حرفی (سازگار با کدهای ۵ حرفی قدیمی)، auth_token و ذخیره کلیدهای عمومی Ed25519/X25519' },
  { method: 'GET', path: '/users/{code}/keys', auth: 'Bearer Token', desc: 'دریافت کلیدهای عمومی فقط برای مخاطب تأییدشده یا خود کاربر' },
  { method: 'POST', path: '/contacts/request', auth: 'Bearer Token', desc: 'ارسال درخواست مخاطب با sender_name/sender_bio اختیاری و پاسخ یکنواخت ۲٠۲ (ضد حدس کد)' },
  { method: 'POST', path: '/contacts/accept', auth: 'Bearer Token', desc: 'تأیید درخواست مخاطب و اعلان آنی در WebSocket' },
  { method: 'POST', path: '/contacts/reject', auth: 'Bearer Token', desc: 'رد یا لغو درخواست در انتظار' },
  { method: 'GET', path: '/contacts', auth: 'Bearer Token', desc: 'لیست مخاطبان تأییدشده و وضعیت آنلاین/آفلاین' },
  { method: 'GET', path: '/contacts/requests', auth: 'Bearer Token', desc: 'درخواست‌های ورودی و خروجی در انتظار' },
  { method: 'DELETE', path: '/contacts/{code}', auth: 'Bearer Token', desc: 'حذف مخاطب در هر دو سمت' },
  { method: 'POST', path: '/contacts/block', auth: 'Bearer Token', desc: 'بلاک کاربر و حذف رابطه مخاطبی' },
  { method: 'DELETE', path: '/contacts/block/{code}', auth: 'Bearer Token', desc: 'رفع بلاک کاربر' },
  { method: 'GET', path: '/contacts/blocked', auth: 'Bearer Token', desc: 'لیست کاربران بلاک‌شده' },
  { method: 'POST', path: '/blobs', auth: 'Bearer Token', desc: 'آپلود جریانی فایل/پیام صوتی رمزشده با هدر X-Recipient' },
  { method: 'GET', path: '/blobs/{id}', auth: 'Bearer Token', desc: 'دانلود فقط برای گیرنده مجاز و حذف خودکار پس از انتقال کامل' },
  { method: 'GET', path: '/turn-credentials', auth: 'Bearer Token', desc: 'صدور username/password موقت ۱ ساعته (HMAC-SHA1) برای coturn' },
  { method: 'GET', path: '/health', auth: 'عمومی', desc: 'بررسی سلامت سریع با خروجی {"status":"ok"}' },
  { method: 'GET', path: '/status', auth: 'Basic Auth', desc: 'صفحه HTML فارسی/RTL مانیتورینگ با فونت پیش‌فرض Vazirmatn (embed شده در باینری)' },
  { method: 'GET', path: '/status/fonts/{file}', auth: 'Basic Auth', desc: 'سرو آفلاین فونت‌های embed شده Vazirmatn (بدون CDN، با allowlist دقیق)' },
  { method: 'GET', path: '/status.json', auth: 'Basic Auth', desc: 'آمار کلی سرور بدون نمایش کد/نام/محتوای پیام' },
];

const WS_EVENTS = [
  'message_send',
  'message_sent',
  'message_receive',
  'message_ack',
  'message_delivered',
  'call_invite',
  'call_ringing',
  'call_accept',
  'call_reject',
  'call_busy',
  'call_cancel',
  'call_end',
  'call_missed',
  'missed_call',
  'event_ack',
  'ice_candidate',
  'call:renegotiate',
  'call:ice_restart',
  'presence_snapshot',
  'presence',
  'contact_request',
  'contact_accepted',
  'ping / pong',
];

export default function App() {
  const [tab, setTab] = useState<Tab>('status');

  return (
    <div dir="rtl" className="min-h-screen bg-[#f3f5f7] text-[#1b2430] font-sans">
      <div className="max-w-4xl mx-auto px-4 py-6">
        <header className="bg-white border border-[#dfe4ea] rounded-xl p-5 mb-5 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-lg bg-[#0f766e]/10 text-[#0f766e] flex items-center justify-center">
              <Server className="w-5 h-5" />
            </div>
            <div>
              <h1 className="text-lg font-bold leading-snug">RelayServer — نسخه 1.2.0</h1>
              <p className="text-xs text-[#5c6773]">
                سرور پیام‌رسان و تماس صوتی خصوصی (Go + SQLite بدون cgo + WebSocket + coturn + فونت Vazirmatn)
              </p>
            </div>
          </div>
          <nav className="flex items-center gap-2" aria-label="بخش‌های مستندات">
            <button
              type="button"
              onClick={() => setTab('status')}
              className={`inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-sm font-medium border transition-colors ${
                tab === 'status'
                  ? 'bg-[#0f766e] text-white border-[#0f766e]'
                  : 'bg-white text-[#1b2430] border-[#dfe4ea] hover:bg-[#f8fafc]'
              }`}
            >
              <Activity className="w-4 h-4" />
              <span>پیش‌نمایش /status</span>
            </button>
            <button
              type="button"
              onClick={() => setTab('api')}
              className={`inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-sm font-medium border transition-colors ${
                tab === 'api'
                  ? 'bg-[#0f766e] text-white border-[#0f766e]'
                  : 'bg-white text-[#1b2430] border-[#dfe4ea] hover:bg-[#f8fafc]'
              }`}
            >
              <BookOpen className="w-4 h-4" />
              <span>مرجع API</span>
            </button>
            <button
              type="button"
              onClick={() => setTab('tree')}
              className={`inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-sm font-medium border transition-colors ${
                tab === 'tree'
                  ? 'bg-[#0f766e] text-white border-[#0f766e]'
                  : 'bg-white text-[#1b2430] border-[#dfe4ea] hover:bg-[#f8fafc]'
              }`}
            >
              <FolderTree className="w-4 h-4" />
              <span>ساختار فایل‌ها</span>
            </button>
          </nav>
        </header>

        {tab === 'status' && (
          <section className="space-y-4">
            <div className="bg-amber-50 border border-amber-200 rounded-xl px-4 py-3 text-xs text-amber-900 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 shrink-0" />
              <span>
                این نما یک پیش‌نمایش ایستا از قالب فایل embed شده <code>internal/status/status.html</code> است.
                در سرور واقعی Go، مقادیر هر ۵ ثانیه از <code>GET /status.json</code> با Basic Auth دریافت می‌شوند.
              </span>
            </div>

            <div className="bg-white border border-[#dfe4ea] rounded-xl p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-[#dfe4ea]">
                <div>
                  <h2 className="text-base font-bold">وضعیت سرور پیام‌رسان خصوصی</h2>
                  <p className="text-xs text-[#5c6773] mt-0.5">نسخه: 1.2.0 | زمان فعالیت: — (داده زنده از سرور Go)</p>
                </div>
                <span className="inline-flex items-center gap-2 px-3 py-1 rounded-full text-xs font-semibold bg-[#e5e9ef] text-[#5c6773]">
                  <span className="w-2.5 h-2.5 rounded-full bg-current" />
                  پیش‌نمایش قالب
                </span>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="border border-[#dfe4ea] rounded-xl p-4">
                  <div className="text-xs text-[#5c6773]">کاربران ثبت‌شده</div>
                  <div className="text-2xl font-bold mt-1 tabular-nums">—</div>
                  <div className="text-xs text-[#5c6773] mt-1">آمار کلی بدون نمایش کد یا نام</div>
                </div>
                <div className="border border-[#dfe4ea] rounded-xl p-4">
                  <div className="text-xs text-[#5c6773]">کاربران آنلاین</div>
                  <div className="text-2xl font-bold mt-1 tabular-nums">—</div>
                  <div className="text-xs text-[#5c6773] mt-1">اتصال‌های فعال WebSocket</div>
                </div>
                <div className="border border-[#dfe4ea] rounded-xl p-4">
                  <div className="text-xs text-[#5c6773]">پیام‌های در صف</div>
                  <div className="text-2xl font-bold mt-1 tabular-nums">—</div>
                  <div className="text-xs text-[#5c6773] mt-1">تماس بی‌پاسخ: — | فایل: —</div>
                </div>
                <div className="border border-[#dfe4ea] rounded-xl p-4">
                  <div className="text-xs text-[#5c6773]">سرویس coturn (تماس صوتی)</div>
                  <div className="text-2xl font-bold mt-1 text-[#5c6773]">—</div>
                  <div className="text-xs text-[#5c6773] mt-1">تست اتصال TCP به پورت سرویس</div>
                </div>
                <div className="border border-[#dfe4ea] rounded-xl p-4">
                  <div className="text-xs text-[#5c6773]">مصرف حافظه (RAM)</div>
                  <div className="text-2xl font-bold mt-1 tabular-nums">—</div>
                  <div className="text-xs text-[#5c6773] mt-1">حافظه سیستم و پردازش Go</div>
                  <div className="w-full h-2 bg-[#e5e9ef] rounded-full mt-2 overflow-hidden" />
                </div>
                <div className="border border-[#dfe4ea] rounded-xl p-4">
                  <div className="text-xs text-[#5c6773]">مصرف دیسک</div>
                  <div className="text-2xl font-bold mt-1 tabular-nums">—</div>
                  <div className="text-xs text-[#5c6773] mt-1">فضای آزاد مسیر داده</div>
                  <div className="w-full h-2 bg-[#e5e9ef] rounded-full mt-2 overflow-hidden" />
                </div>
              </div>
            </div>
          </section>
        )}

        {tab === 'api' && (
          <section className="space-y-4">
            <div className="bg-white border border-[#dfe4ea] rounded-xl overflow-hidden">
              <div className="px-5 py-3 border-b border-[#dfe4ea] font-bold text-sm">
                مسیرهای HTTP (جزئیات و نمونه‌های JSON در <code>docs/API.md</code>)
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-sm text-right">
                  <thead className="bg-[#f8fafc] text-xs text-[#5c6773]">
                    <tr>
                      <th className="px-4 py-2.5 font-medium">متد</th>
                      <th className="px-4 py-2.5 font-medium">مسیر</th>
                      <th className="px-4 py-2.5 font-medium">احراز هویت</th>
                      <th className="px-4 py-2.5 font-medium">توضیح</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#dfe4ea]">
                    {HTTP_ENDPOINTS.map((ep) => (
                      <tr key={`${ep.method}-${ep.path}`}>
                        <td className="px-4 py-2.5 font-mono text-xs font-bold text-[#0f766e]" dir="ltr">
                          {ep.method}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-xs" dir="ltr">
                          {ep.path}
                        </td>
                        <td className="px-4 py-2.5 text-xs text-[#5c6773]">{ep.auth}</td>
                        <td className="px-4 py-2.5 text-xs">{ep.desc}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="bg-white border border-[#dfe4ea] rounded-xl p-5">
              <h2 className="text-sm font-bold mb-3">رویدادهای WebSocket (<code dir="ltr">/ws</code>)</h2>
              <div className="flex flex-wrap gap-2" dir="ltr">
                {WS_EVENTS.map((ev) => (
                  <code
                    key={ev}
                    className="px-2.5 py-1 text-xs rounded-md bg-[#f3f5f7] border border-[#dfe4ea] text-[#1b2430]"
                  >
                    {ev}
                  </code>
                ))}
              </div>
            </div>
          </section>
        )}

        {tab === 'tree' && (
          <section className="bg-white border border-[#dfe4ea] rounded-xl p-5">
            <h2 className="text-sm font-bold mb-3">ساختار پروژه Go در پوشه <code dir="ltr">relayserver/</code></h2>
            <pre
              dir="ltr"
              className="text-xs font-mono leading-relaxed bg-[#1b2430] text-[#f3f5f7] rounded-lg p-4 overflow-x-auto"
            >
              {FILE_TREE}
            </pre>
          </section>
        )}
      </div>
    </div>
  );
}
