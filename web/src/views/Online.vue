<script setup>
import { ref, onMounted, onUnmounted, inject } from 'vue'
import { api } from '../api'

const say = inject('toast')
const rows = ref([])
const updated = ref('')
const stale = ref(false)
const file = ref('')
const busy = ref(false)
const auto = ref(true)
let timer = null

// 在线时长：1天 02:03:04 / 02:03:04
function dur(sec) {
  sec = Math.max(0, Number(sec) || 0)
  const d = Math.floor(sec / 86400)
  const p = (n) => String(n).padStart(2, '0')
  const t = `${p(Math.floor((sec % 86400) / 3600))}:${p(Math.floor((sec % 3600) / 60))}:${p(sec % 60)}`
  return d > 0 ? `${d}天 ${t}` : t
}

function bytes(n) {
  n = Number(n) || 0
  const u = ['B', 'KB', 'MB', 'GB', 'TB']
  let i = 0
  while (n >= 1024 && i < u.length - 1) {
    n /= 1024
    i++
  }
  return (i === 0 ? n : n.toFixed(1)) + ' ' + u[i]
}

function where(s) {
  if (s.geo && s.geo.text) return s.geo.text
  if (s.geoError) return '查询失败'
  return '—'
}

function stamp(t) {
  if (!t) return ''
  const d = new Date(t)
  const p = (n) => String(n).padStart(2, '0')
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`
}

async function load() {
  if (busy.value) return
  busy.value = true
  try {
    const d = await api.online()
    rows.value = d.sessions || []
    updated.value = d.updated || ''
    stale.value = !!d.stale
    file.value = d.file || ''
  } catch (e) {
    say(e.message, 'err')
  } finally {
    busy.value = false
  }
}

function startAuto() {
  stopAuto()
  if (auto.value) timer = setInterval(load, 5000)
}
function stopAuto() {
  if (timer) clearInterval(timer)
  timer = null
}
function toggleAuto() {
  auto.value = !auto.value
  startAuto()
}

onMounted(() => {
  load()
  startAuto()
})
onUnmounted(stopAuto)
</script>

<template>
  <div class="card">
    <h2>
      当前在线用户 <span class="muted">（{{ rows.length }} 人<span v-if="updated"> · 快照 {{ stamp(updated) }}</span>）</span>
    </h2>
    <div class="row" style="margin-bottom:12px">
      <button :disabled="busy" @click="load">刷新</button>
      <label class="muted"><input type="checkbox" :checked="auto" @change="toggleAuto" /> 每 5 秒自动刷新</label>
      <span class="muted" style="font-size:12px">RX = 客户端→服务端数据，TX = 服务端→客户端数据（不含控制帧）</span>
    </div>
    <p v-if="stale" class="muted" style="color:var(--warn);margin:0 0 10px">
      快照已过期（VPN 进程可能没在运行），下面不显示旧会话。
    </p>

    <table v-if="rows.length">
      <thead>
        <tr>
          <th style="width:110px">用户名</th>
          <th style="width:110px">在线时间</th>
          <th style="width:140px">用户 IP</th>
          <th>IP 归属地</th>
          <th style="width:120px">VPN IP</th>
          <th style="width:100px">RX</th>
          <th style="width:100px">TX</th>
          <th style="width:210px">客户端类型</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="s in rows" :key="s.vpnIp">
          <td class="mono">{{ s.user }}</td>
          <td class="mono">{{ dur(s.seconds) }}</td>
          <td class="mono">{{ s.peerIp }}</td>
          <td>{{ where(s) }}</td>
          <td class="mono">{{ s.vpnIp }}</td>
          <td class="mono">{{ bytes(s.rx) }}</td>
          <td class="mono">{{ bytes(s.tx) }}</td>
          <td>
            <span :title="s.ua || ''">{{ s.client || '未知' }}</span>
            <span class="tag" :class="s.dtls ? 'ok' : 'warn'" style="margin-left:6px">{{ s.dtls ? 'UDP' : 'TCP' }}</span>
          </td>
        </tr>
      </tbody>
    </table>
    <p v-else-if="!busy" class="muted">{{ stale ? '快照已过期，确认 VPN 服务在运行。' : '当前没有在线用户。' }}</p>

    <p class="muted mono" style="font-size:12px;margin-top:10px" v-if="file">快照文件：{{ file }}</p>
  </div>
</template>
