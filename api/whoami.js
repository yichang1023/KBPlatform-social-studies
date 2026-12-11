'use strict';
/* 回報「這個連線從哪個網路來」,給登入稽核紀錄用(判斷是不是同一個網路、是不是在學校)。
 *   GET /api/whoami  → { ip: '140.112.5.x' }
 * 隱私:只回傳「遮掉最後一段」的網段(IPv4 遮最後 8 位元、IPv6 只留前 3 組),完整 IP 不會離開這個函式、也不會被存下來。
 * 防護:只接受本站來源、每個網路位址每分鐘最多 30 次。 */
const { clientIp, rate, originOk, send } = require('./_guard');

function realIp(req) {
  const h = req.headers || {};
  // Vercel 會自己填入真正的連線位址;不信任使用者自己帶的 x-forwarded-for 第一段,所以優先用 Vercel 的欄位
  const v = String(h['x-vercel-forwarded-for'] || h['x-real-ip'] || '').split(',')[0].trim();
  return v || clientIp(req);
}
function mask(ip) {
  ip = String(ip || '').trim();
  const m4 = ip.match(/^(?:::ffff:)?(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}$/i);
  if (m4) return m4[1] + '.' + m4[2] + '.' + m4[3] + '.x';
  if (/^[0-9a-f:]+$/i.test(ip) && ip.indexOf(':') >= 0) {
    const g = ip.split(':').filter((s, i, a) => s !== '' || i === 0 || i === a.length - 1).slice(0, 3);
    return g.join(':') + '::x';
  }
  return '';
}

module.exports = async function handler(req, res) {
  try {
    if (req.method !== 'GET') { res.setHeader('Allow', 'GET'); return send(res, 405, { error: '不支援這個方法' }); }
    if (!originOk(req)) return send(res, 403, { error: '只接受從本站發出的請求。' });
    const ip = realIp(req);
    if (!rate('whoami:' + ip, 30, 60000)) return send(res, 429, { error: '請求太頻繁' });
    return send(res, 200, { ip: mask(ip) });
  } catch (e) {
    return send(res, 500, { error: '發生錯誤' });
  }
};
module.exports.mask = mask;
