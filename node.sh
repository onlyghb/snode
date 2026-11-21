#!/usr/bin/env bash
#
# sing-box 多节点管理脚本: 一个服务承载多个节点, 每个节点独立出站 (直连 / 中转 / 分流)
# 协议: VLESS+Reality+Vision / AnyTLS / Shadowsocks / SOCKS5
# 平台: systemd Linux, x86_64 / aarch64 / armv7, sing-box >= 1.14
# 用法: bash node.sh [子命令], 不带参数进入菜单
#

set -o errexit
set -o nounset
set -o pipefail

# ====== 全局变量 ======
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
PLAIN='\033[0m'

WORK_DIR="/etc/sing-box"
CONFIG_FILE="${WORK_DIR}/config.json"
STORE_FILE="${WORK_DIR}/nodes.json"
LINKS_DIR="${WORK_DIR}/links"
ACME_DIR="${WORK_DIR}/acme"
LOG_FILE="/var/log/sing-box.log"
# info 会逐条记录客户端 IP 和访问的域名; 想完全不留痕改成 panic
LOG_LEVEL="warn"
BIN_PATH="/usr/local/bin/sing-box"
SERVICE_NAME="sing-box"
SERVICE_FILE="/etc/systemd/system/sing-box.service"

GH_API="https://api.github.com/repos/SagerNet/sing-box/releases/latest"
MIN_VERSION="1.14.0"
SCRIPT_URL="https://raw.githubusercontent.com/onlyghb/snode/main/node.sh"

# Reality 节点的默认监听端口 (被占用时自动回退为随机高位端口)
REALITY_DEFAULT_PORT=33441

# Reality 内置借用 SNI 候选 (TLS 1.3 + H2)
# 筛选标准: TLS 1.3 + H2 + X25519, 首页不跨域跳转, 国内未被墙且国内用户不走大陆 CDN;
# 分散在几家 CDN, VPS 恰好在 AWS 时能命中同 ASN
DEFAULT_SNI_LIST=(
    "www.cisco.com"            # Akamai
    "www.intel.com"            # Akamai
    "www.arm.com"              # Akamai
    "www.ea.com"               # Akamai
    "www.nvidia.com"           # Akamai
    "www.hkex.com.hk"          # Akamai
    "www.singaporeair.com"     # Akamai
    "steamcdn-a.akamaihd.net"  # Akamai
    "assets-www.xbox.com"      # Akamai
    "d1.awsstatic.com"         # CloudFront (AWS)
    "downloadmirror.intel.com" # CloudFront (AWS)
    "www.asus.com"             # CloudFront (AWS)
    "www.logitech.com"         # CloudFront (AWS)
    "www.python.org"           # Fastly
    "www.nintendo.com"         # Fastly
    "gsp-ssl.ls.apple.com"     # Apple
)

ADS_RULESET_URL="https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs"

# ====== 通用输出 ======
log()  { printf "${CYAN}[*]${PLAIN} %s\n" "$*"; }
ok()   { printf "${GREEN}[✓]${PLAIN} %s\n" "$*"; }
warn() { printf "${YELLOW}[!]${PLAIN} %s\n" "$*"; }
err()  { printf "${RED}[x]${PLAIN} %s\n" "$*" >&2; }
die()  { err "$*"; exit 1; }

press_enter() { read -r -p "$(printf "${CYAN}按回车键继续...${PLAIN}")" _; }

# ====== 系统检测 ======
require_root() {
    [[ $EUID -eq 0 ]] || die "请以 root 身份运行: sudo bash $0"
}

detect_os() {
    [[ -f /etc/os-release ]] || die "无法识别系统 (/etc/os-release 缺失)"
    command -v systemctl >/dev/null 2>&1 || die "本脚本依赖 systemd (未找到 systemctl)"
}

detect_arch() {
    case "$(uname -m)" in
        x86_64|amd64)  ARCH="amd64" ;;
        aarch64|arm64) ARCH="arm64" ;;
        armv7l)        ARCH="armv7" ;;
        *) die "不支持的 CPU 架构: $(uname -m)" ;;
    esac
}

install_deps() {
    local pkgs=(curl tar jq openssl iproute2 ca-certificates qrencode)
    log "安装依赖: ${pkgs[*]}"
    if command -v apt-get >/dev/null 2>&1; then
        DEBIAN_FRONTEND=noninteractive apt-get update -y >/dev/null
        DEBIAN_FRONTEND=noninteractive apt-get install -y "${pkgs[@]}" >/dev/null
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y "${pkgs[@]}" >/dev/null
    else
        warn "未识别的包管理器，请手动确保以下命令可用: ${pkgs[*]}"
    fi
    ok "依赖安装完成"
}

# ====== 工具函数 ======
get_public_ip() {
    local ip
    ip=$(curl -fsSL --max-time 5 https://api.ipify.org 2>/dev/null \
       || curl -fsSL --max-time 5 https://ifconfig.me 2>/dev/null \
       || curl -fsSL --max-time 5 https://ipinfo.io/ip 2>/dev/null \
       || true)
    [[ -n "${ip}" ]] && printf "%s" "${ip}" && return 0
    return 1
}

# 公网 IP -> 国家码 (ISO2, 用于节点自动命名)
detect_region() {
    local ip="$1" cc
    cc=$(curl -fsSL --max-time 5 "https://ipinfo.io/${ip}/country" 2>/dev/null | tr -d '[:space:]' || true)
    [[ "${cc}" =~ ^[A-Za-z]{2}$ ]] && printf '%s' "${cc^^}" || printf ''
}

# IP -> ASN 号 (如 AS31898), 用于 Reality SNI 同 ASN 优选; 查询失败输出空
ip_asn() {
    local ip="$1" asn
    asn=$(curl -fsSL --max-time 5 "https://ipinfo.io/${ip}/org" 2>/dev/null | awk '{print $1}' || true)
    [[ "${asn}" =~ ^AS[0-9]+$ ]] && printf '%s' "${asn}" || printf ''
}

# 国家码 -> 旗帜 emoji (本地计算, 无网络)
cc_to_flag() {
    local cc="${1^^}" a b
    [[ "${cc}" =~ ^[A-Z]{2}$ ]] || return 0
    printf -v a '%08x' $((0x1F1E6 + $(printf '%d' "'${cc:0:1}") - 65))
    printf -v b '%08x' $((0x1F1E6 + $(printf '%d' "'${cc:1:1}") - 65))
    printf "\\U${a}\\U${b}"
}

random_port() { shuf -i 30000-60000 -n 1; }
random_short_id() { openssl rand -hex 8; }

is_port_in_use() {
    ss -lntu 2>/dev/null | awk '{print $5}' | grep -E ":$1\$" >/dev/null
}

# 端口是否已被本脚本管理的其它节点占用 ($2 为允许重复的节点 id, 修改端口时用)
is_port_taken_by_node() {
    local port="$1" self="${2:-}"
    [[ -f "${STORE_FILE}" ]] || return 1
    jq -e --argjson p "${port}" --arg self "${self}" \
        'any(.nodes[]; .port == $p and .id != $self)' "${STORE_FILE}" >/dev/null 2>&1
}

# 端口输入 + 双重占用校验 (其它节点 / 系统监听), 结果写入全局 PORT
ask_port() {
    local prompt="$1" default_port="${2:-}" self="${3:-}" in
    if [[ -z "${default_port}" ]]; then
        default_port=$(random_port)
        while is_port_in_use "${default_port}" || is_port_taken_by_node "${default_port}" "${self}"; do
            default_port=$(random_port)
        done
    fi
    while :; do
        read -r -p "${prompt} [回车默认 ${default_port}]: " in
        in=${in:-${default_port}}
        if [[ ! "${in}" =~ ^[0-9]+$ ]] || (( in < 1 || in > 65535 )); then
            warn "端口必须是 1-65535 的数字"; continue
        fi
        if is_port_taken_by_node "${in}" "${self}"; then
            warn "端口 ${in} 已被本机的其它节点占用"; continue
        fi
        if [[ "${in}" != "${default_port}" ]] && is_port_in_use "${in}"; then
            warn "端口 ${in} 已被系统上的其它程序监听"
            local yn
            read -r -p "仍然使用该端口? [y/N]: " yn
            [[ "${yn,,}" == "y" ]] || continue
        fi
        PORT="${in}"
        return 0
    done
}

# URL 编码 (jq @uri 能正确处理中文)
urlencode() {
    jq -nr --arg s "$1" '$s|@uri'
}

# URL 解码: %XX 还原 (链接 userinfo 里的 + 是字面量, SS-2022 的 base64 密钥常含 +, 不能转成空格)
urldecode() {
    local s="$1"
    printf '%b' "${s//%/\\x}"
}

# base64 / base64url 解码, 自动补齐 =
b64decode() {
    local str="$1"
    str="${str//-/+}"
    str="${str//_//}"
    case $(( ${#str} % 4 )) in
        2) str="${str}==" ;;
        3) str="${str}=" ;;
    esac
    printf '%s' "${str}" | base64 -d 2>/dev/null || true
}

# 终端显示宽度 (CJK 按 2 列计), 用于把中文节点名对齐成表格
str_width() {
    local s="$1" chars bytes
    chars=${#s}
    bytes=$(LC_ALL=C; printf '%s' "${s}" | wc -c)
    printf '%d' $(( chars + (bytes - chars) / 2 ))
}

pad_to() {
    local s="$1" want="$2" w
    w=$(str_width "${s}")
    printf '%s' "${s}"
    (( want > w )) && printf '%*s' $(( want - w )) ''
    return 0
}

# ====== 版本比较 ======
# version_ge A B -> A >= B (忽略 -alpha/-rc 等后缀)
version_ge() {
    local a="${1%%-*}" b="${2%%-*}"
    local -a A B
    IFS='.' read -ra A <<< "${a}"
    IFS='.' read -ra B <<< "${b}"
    local i x y
    for i in 0 1 2; do
        x="${A[i]:-0}"; y="${B[i]:-0}"
        x=$((10#${x//[^0-9]/} + 0)); y=$((10#${y//[^0-9]/} + 0))
        (( x > y )) && return 0
        (( x < y )) && return 1
    done
    return 0
}

installed_version() {
    [[ -x "${BIN_PATH}" ]] || return 1
    "${BIN_PATH}" version 2>/dev/null | awk '/version/ {print $3; exit}'
}

# ====== sing-box 安装 ======
# 取最新稳定版 (/releases/latest 不会返回 alpha / rc 预发布版本)
get_latest_version() {
    local v
    v=$(curl -fsSL --max-time 10 "${GH_API}" \
        | jq -r '.tag_name' 2>/dev/null \
        | sed 's/^v//' || true)
    [[ -n "${v}" && "${v}" != "null" ]] || die "获取最新 sing-box 稳定版版本号失败，请检查网络"
    printf "%s" "${v}"
}

download_singbox() {
    local version="$1"
    local url="https://github.com/SagerNet/sing-box/releases/download/v${version}/sing-box-${version}-linux-${ARCH}.tar.gz"
    local tmp
    tmp="$(mktemp -d)"
    log "下载 sing-box v${version} (${ARCH}) ..."
    curl -fL --retry 3 --connect-timeout 10 -o "${tmp}/sb.tar.gz" "${url}" \
        || { rm -rf "${tmp}"; die "下载失败: ${url}"; }
    tar -xzf "${tmp}/sb.tar.gz" -C "${tmp}"
    install -m 0755 "${tmp}/sing-box-${version}-linux-${ARCH}/sing-box" "${BIN_PATH}"
    rm -rf "${tmp}"
    ok "已安装 sing-box: $("${BIN_PATH}" version | head -1)"
}

# 确保已安装且版本 >= MIN_VERSION (低于基线的版本不认识本脚本生成的配置)
ensure_singbox() {
    detect_arch
    local cur
    cur=$(installed_version || true)
    if [[ -z "${cur}" ]]; then
        download_singbox "$(get_latest_version)"
        return
    fi
    if version_ge "${cur}" "${MIN_VERSION}"; then
        log "当前 sing-box 版本: ${cur}"
        return
    fi
    warn "当前 sing-box ${cur} 低于本脚本要求的 ${MIN_VERSION}, 正在升级到最新稳定版..."
    download_singbox "$(get_latest_version)"
}

# ====== systemd 服务 ======
write_service() {
    cat > "${SERVICE_FILE}" <<EOF
[Unit]
Description=sing-box Service
Documentation=https://sing-box.sagernet.org
After=network.target nss-lookup.target

[Service]
User=root
Type=simple
# 服务端不需要 SYS_PTRACE (进程匹配) 与 DAC_READ_SEARCH (读任意文件), 缩小被攻破后的影响面
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
NoNewPrivileges=true
# 新建的日志 / cache.db / ACME 数据只有 root 可读
UMask=0077
ProtectSystem=strict
ReadWritePaths=${WORK_DIR} ${LOG_FILE%/*}
ProtectHome=true
PrivateTmp=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
ExecStart=${BIN_PATH} -D ${WORK_DIR} run -c ${CONFIG_FILE}
Restart=on-failure
RestartSec=10s
LimitNOFILE=infinity

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
}

restart_and_verify() {
    if (( $(node_count) == 0 )); then
        systemctl stop "${SERVICE_NAME}" 2>/dev/null || true
        warn "当前没有任何节点, 已停止 sing-box 服务"
        return 0
    fi
    systemctl restart "${SERVICE_NAME}"
    sleep 1
    if systemctl is-active --quiet "${SERVICE_NAME}"; then
        ok "sing-box 已运行"
        return 0
    fi
    err "sing-box 启动失败, 最近日志:"
    journalctl -u "${SERVICE_NAME}" -n 30 --no-pager || true
    die "请检查配置 (端口占用 / 域名解析 / 证书申请) 后重试"
}

# ====== 节点仓库 (nodes.json) ======
require_store() {
    [[ -f "${STORE_FILE}" ]] || die "尚未初始化, 请先执行安装: bash $0 install"
}

store_init() {
    mkdir -p "${WORK_DIR}" "${LINKS_DIR}"
    chmod 700 "${LINKS_DIR}"
    [[ -f "${STORE_FILE}" ]] && return 0
    local ip region asn
    ip=$(get_public_ip || true)
    if [[ -z "${ip}" ]]; then
        read -r -p "未自动检测到公网 IP，请手动输入: " ip
    else
        local in_ip
        read -r -p "检测到公网 IP: ${ip} (回车确认或重新输入): " in_ip
        ip=${in_ip:-${ip}}
    fi
    log "检测节点地区与 ASN..."
    region=$(detect_region "${ip}")
    asn=$(ip_asn "${ip}")
    if [[ -n "${region}" ]]; then
        ok "地区: ${region} $(cc_to_flag "${region}")${asn:+  ${asn}}"
    else
        warn "未能识别地区, 跳过地区命名"
    fi
    ( umask 077
      jq -n --arg ip "${ip}" --arg region "${region}" --arg asn "${asn}" \
          '{server_ip: $ip, region: $region, asn: $asn, upstreams: [], nodes: []}' > "${STORE_FILE}" )
}

# 对仓库做一次原子修改: store_update [jq 参数...] '<jq 程序>'
store_update() {
    local tmp
    tmp=$(mktemp)
    if jq "$@" "${STORE_FILE}" > "${tmp}"; then
        mv "${tmp}" "${STORE_FILE}"
        chmod 600 "${STORE_FILE}"
    else
        rm -f "${tmp}"
        die "更新 ${STORE_FILE} 失败"
    fi
}

node_count()     { jq '.nodes | length' "${STORE_FILE}"; }
upstream_count() { jq '.upstreams | length' "${STORE_FILE}"; }
server_ip()      { jq -r '.server_ip' "${STORE_FILE}"; }
server_region()  { jq -r '.region // ""' "${STORE_FILE}"; }
server_asn()     { jq -r '.asn // ""' "${STORE_FILE}"; }

next_node_id() {
    local max
    max=$(jq -r '[.nodes[].id | ltrimstr("n") | tonumber?] | max // 0' "${STORE_FILE}")
    printf 'n%d' $((max + 1))
}

next_upstream_tag() {
    local max
    max=$(jq -r '[.upstreams[].tag | ltrimstr("up") | tonumber?] | max // 0' "${STORE_FILE}")
    printf 'up%d' $((max + 1))
}

node_json_by_index() { jq -r --argjson i "$1" '.nodes[$i]' "${STORE_FILE}"; }

node_type_label() {
    case "$1" in
        vless-reality) printf 'VLESS+Reality' ;;
        anytls)        printf 'AnyTLS' ;;
        shadowsocks)   printf 'Shadowsocks' ;;
        socks)         printf 'SOCKS5' ;;
        *)             printf '%s' "$1" ;;
    esac
}

upstream_label() {
    local tag="$1"
    [[ "${tag}" == "direct" || -z "${tag}" ]] && { printf '直连'; return; }
    jq -r --arg t "${tag}" \
        '(.upstreams[] | select(.tag == $t) | "\(.name) [\(.type) \(.host):\(.port)]") // ("? " + $t)' \
        "${STORE_FILE}"
}

# 节点出站策略的一行摘要
node_route_label() {
    local n="$1" mode
    mode=$(jq -r '.route.mode' <<< "${n}")
    case "${mode}" in
        direct)   printf '直连' ;;
        upstream) printf '全量中转 → %s' "$(upstream_label "$(jq -r '.route.outbound' <<< "${n}")")" ;;
        split)
            local parts
            parts=$(jq -r '[.route.rules[] | .ruleset] | join(",")' <<< "${n}")
            printf '分流 (%s) → 上游, 其余直连' "${parts}"
            ;;
        *) printf '%s' "${mode}" ;;
    esac
}

# ====== 规则集 ======
get_ruleset_url() {
    local r="$1"
    case "${r}" in
        ai|youtube|netflix|disney|tiktok|bilibili|spotify)
            echo "https://github.com/DustinWin/ruleset_geodata/releases/download/sing-box-ruleset/${r}.srs"
            ;;
        google-cn)
            echo "https://github.com/DustinWin/ruleset_geodata/releases/download/sing-box-ruleset/google-cn.srs"
            ;;
        *)
            # 兜底使用 SagerNet 的 geosite 规则集
            echo "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-${r}.srs"
            ;;
    esac
}

ruleset_label() {
    case "$1" in
        ai)        printf 'AI 平台 (OpenAI / Claude / ChatGPT 等)' ;;
        google)    printf '谷歌服务' ;;
        anthropic) printf 'Anthropic (Claude)' ;;
        telegram)  printf 'Telegram' ;;
        youtube)   printf 'YouTube' ;;
        netflix)   printf 'Netflix' ;;
        disney)    printf 'Disney+' ;;
        github)    printf 'GitHub' ;;
        *)         printf '自定义规则集 [%s]' "$1" ;;
    esac
}

# 收集所有节点用到的规则集, 生成 {名称: 下载地址} 供配置生成使用
ruleset_url_map() {
    local out='{}' r
    while read -r r; do
        [[ -z "${r}" ]] && continue
        out=$(jq --arg k "${r}" --arg v "$(get_ruleset_url "${r}")" '. + {($k): $v}' <<< "${out}")
    done < <(jq -r '[.nodes[] | select(.route.mode == "split") | .route.rules[].ruleset] | unique[]' "${STORE_FILE}")
    printf '%s' "${out}"
}

# ====== 配置生成 ======
# config.json 由 jq 从 nodes.json 生成, 用户输入都经 jq 转义
config_jq_program() {
    cat <<'JQPROG'
def inbound_of($n):
  ("in-" + $n.id) as $tag |
  if $n.type == "vless-reality" then
    { type: "vless", tag: $tag, listen: "::", listen_port: $n.port,
      users: [ { uuid: $n.uuid, flow: "xtls-rprx-vision" } ],
      tls: { enabled: true, server_name: $n.sni,
             reality: { enabled: true,
                        handshake: { server: $n.sni, server_port: 443 },
                        private_key: $n.private_key,
                        short_id: [ $n.short_id ] } } }
  elif $n.type == "anytls" then
    { type: "anytls", tag: $tag, listen: "::", listen_port: $n.port,
      users: [ { name: "default", password: $n.password } ],
      tls: { enabled: true, server_name: $n.domain,
             certificate_provider: ("cert-" + $n.id) } }
    + ( if (($n.padding_scheme // []) | length) > 0
        then { padding_scheme: $n.padding_scheme } else {} end )
  elif $n.type == "shadowsocks" then
    { type: "shadowsocks", tag: $tag, listen: "::", listen_port: $n.port,
      method: $n.method, password: $n.password }
  elif $n.type == "socks" then
    { type: "socks", tag: $tag, listen: "::", listen_port: $n.port,
      users: ( if (($n.username // "") == "") then []
               else [ { username: $n.username, password: $n.password } ] end ) }
  else
    error("不支持的节点类型: " + ($n.type | tostring))
  end;

def outbound_of($u):
  if $u.type == "shadowsocks" then
    { type: "shadowsocks", tag: $u.tag, server: $u.host, server_port: $u.port,
      method: $u.method, password: $u.password }
  elif $u.type == "socks" then
    { type: "socks", tag: $u.tag, server: $u.host, server_port: $u.port, version: "5" }
    + ( if (($u.username // "") == "") then {}
        else { username: $u.username, password: $u.password } end )
  elif $u.type == "http" then
    { type: "http", tag: $u.tag, server: $u.host, server_port: $u.port }
    + ( if (($u.username // "") == "") then {}
        else { username: $u.username, password: $u.password } end )
  elif $u.type == "vless" then
    { type: "vless", tag: $u.tag, server: $u.host, server_port: $u.port,
      uuid: $u.uuid, flow: "xtls-rprx-vision", packet_encoding: "xudp",
      tls: { enabled: true, server_name: $u.sni,
             utls: { enabled: true, fingerprint: "chrome" },
             reality: { enabled: true, public_key: $u.public_key, short_id: $u.short_id } } }
  elif $u.type == "anytls" then
    { type: "anytls", tag: $u.tag, server: $u.host, server_port: $u.port,
      password: $u.password,
      tls: { enabled: true, server_name: (if (($u.sni // "") == "") then $u.host else $u.sni end) } }
  else
    error("不支持的上游出口类型: " + ($u.type | tostring))
  end;

def cert_provider_of($n):
  { type: "acme", tag: ("cert-" + $n.id), domain: [ $n.domain ],
    email: $n.email, provider: ($n.acme_provider // "letsencrypt"),
    data_directory: $acme_dir };

# 每个节点的路由: 先分流规则, 再兜底出站 (首次命中)。
# 直连流量先 resolve 再拦私有地址, 堵住"域名解析到 127.0.0.1"的绕过;
# 发往上游的不 resolve, 免得中转机把每个域名都暴露给本地 DNS。
def rules_of($n):
  [ "in-" + $n.id ] as $in |
  ( if $n.route.mode == "split"
    then [ $n.route.rules[]
           | { inbound: $in, rule_set: [ "rs-" + .ruleset ],
               action: "route", outbound: .outbound } ]
    else [] end )
  + ( if $n.route.mode == "upstream"
      then [ { inbound: $in, action: "route", outbound: $n.route.outbound } ]
      else [ { inbound: $in, action: "resolve" },
             { inbound: $in, ip_is_private: true, action: "reject" },
             { inbound: $in, action: "route", outbound: "direct" } ] end );

[ .nodes[] | select(.type == "anytls") ] as $acme_nodes |
( [ .nodes[] | select(.route.mode == "split") | .route.rules[].ruleset ] | unique ) as $used_rulesets |

{ log: { level: $log_level, output: $log_file, timestamp: true },
  experimental: { cache_file: { enabled: true } } }
+ ( if ($acme_nodes | length) > 0
    then { certificate_providers: [ $acme_nodes[] | cert_provider_of(.) ] }
    else {} end )
# http-direct 不写 detour 即为本机直连 (sing-box 拒绝 detour 到空的 direct 出站)
+ { http_clients: [ { tag: "http-direct" } ],
    dns: { servers: [ { type: "local", tag: "dns-local" } ],
           strategy: "ipv4_only",
           final: "dns-local" },
    inbounds: [ .nodes[] | inbound_of(.) ],
    outbounds: ( [ { type: "direct", tag: "direct" } ] + [ .upstreams[] | outbound_of(.) ] ),
    route: {
      default_http_client: "http-direct",
      default_domain_resolver: { server: "dns-local" },
      # 内置广告规则集用 builtin- 前缀, 与用户规则集的 rs- 前缀分开, 避免自定义名 ads 撞 tag
      rule_set: ( [ { type: "remote", tag: "builtin-ads", format: "binary",
                      url: $ads_url, http_client: "http-direct" } ]
                  + [ $used_rulesets[]
                      | { type: "remote", tag: ("rs-" + .), format: "binary",
                          url: $rulesets[.], http_client: "http-direct" } ] ),
      rules: ( [ { action: "sniff" },
                 { protocol: "dns", action: "hijack-dns" },
                 { rule_set: [ "builtin-ads" ], action: "reject" },
                 # 禁止经代理访问本机 / 内网 / 云元数据 (不影响客户端访问自家局域网和连接上游)
                 { ip_is_private: true, action: "reject" },
                 { domain: [ "localhost" ], domain_suffix: [ ".localhost" ], action: "reject" },
                 # 防滥用: 发信和 BT 容易导致 VPS 被封
                 { port: [ 25 ], action: "reject" },
                 { protocol: [ "bittorrent" ], action: "reject" } ]
               + [ .nodes[] | rules_of(.)[] ] ),
      final: "direct",
      auto_detect_interface: true
    } }
JQPROG
}

# 把配置里的凭据类字段打码, 用于报错输出 (避免把私钥 / 密码 / 上游地址贴进 issue 或群里)
mask_secrets() {
    jq 'reduce ( paths(scalars)
                 | select( any(.[]; . == "private_key" or . == "public_key" or . == "short_id"
                                    or . == "uuid" or . == "password" or . == "username"
                                    or . == "email")
                           or (.[0] == "outbounds" and .[-1] == "server") ) ) as $p
          (.; setpath($p; "***"))'
}

build_config() {
    require_store
    local tmp prog check_out
    prog=$(config_jq_program)
    tmp=$(mktemp)
    if ! jq --arg log_file "${LOG_FILE}" \
            --arg log_level "${LOG_LEVEL}" \
            --arg acme_dir "${ACME_DIR}" \
            --arg ads_url "${ADS_RULESET_URL}" \
            --argjson rulesets "$(ruleset_url_map)" \
            "${prog}" "${STORE_FILE}" > "${tmp}"; then
        rm -f "${tmp}"
        die "生成配置失败, 请检查 ${STORE_FILE}"
    fi
    if ! check_out=$("${BIN_PATH}" check -c "${tmp}" 2>&1); then
        err "生成的配置未通过 sing-box 校验, 已保留原有配置。校验报错:"
        printf '%s\n' "${check_out}" >&2
        err "生成的配置 (密钥 / 密码 / UUID / 上游地址已打码):"
        mask_secrets < "${tmp}" >&2 || true
        rm -f "${tmp}"
        die "请反馈上述报错与打码后的配置 (不要贴未打码的 config.json)"
    fi
    mv "${tmp}" "${CONFIG_FILE}"
    chmod 600 "${CONFIG_FILE}"
    ok "已写入 ${CONFIG_FILE} ($(node_count) 个节点)"
}

# ====== 分享链接 / 客户端配置 ======
node_display_name() {
    local n="$1" name flag
    name=$(jq -r '.name' <<< "${n}")
    flag=$(cc_to_flag "$(server_region)")
    printf '%s' "${flag:+${flag} }${name}"
}

# 单个节点的分享链接
node_share_link() {
    local n="$1" ip="$2"
    local type port name
    type=$(jq -r '.type' <<< "${n}")
    port=$(jq -r '.port' <<< "${n}")
    name=$(urlencode "$(node_display_name "${n}")")
    case "${type}" in
        vless-reality)
            local uuid sni pbk sid
            uuid=$(jq -r '.uuid' <<< "${n}")
            sni=$(jq -r '.sni' <<< "${n}")
            pbk=$(jq -r '.public_key' <<< "${n}")
            sid=$(jq -r '.short_id' <<< "${n}")
            printf 'vless://%s@%s:%s?encryption=none&flow=xtls-rprx-vision&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=tcp&headerType=none#%s' \
                "${uuid}" "${ip}" "${port}" "${sni}" "${pbk}" "${sid}" "${name}"
            ;;
        anytls)
            local domain pass
            domain=$(jq -r '.domain' <<< "${n}")
            pass=$(urlencode "$(jq -r '.password' <<< "${n}")")
            printf 'anytls://%s@%s:%s#%s' "${pass}" "${domain}" "${port}" "${name}"
            ;;
        shadowsocks)
            # SIP002: ss://base64url(method:password)@host:port#tag
            local method pass userinfo
            method=$(jq -r '.method' <<< "${n}")
            pass=$(jq -r '.password' <<< "${n}")
            userinfo=$(printf '%s:%s' "${method}" "${pass}" | base64 | tr -d '\n')
            userinfo="${userinfo//+/-}"; userinfo="${userinfo//\//_}"; userinfo="${userinfo//=/}"
            printf 'ss://%s@%s:%s#%s' "${userinfo}" "${ip}" "${port}" "${name}"
            ;;
        socks)
            local user pass
            user=$(urlencode "$(jq -r '.username // ""' <<< "${n}")")
            pass=$(urlencode "$(jq -r '.password // ""' <<< "${n}")")
            if [[ -n "$(jq -r '.username // ""' <<< "${n}")" ]]; then
                printf 'socks5://%s:%s@%s:%s#%s' "${user}" "${pass}" "${ip}" "${port}" "${name}"
            else
                printf 'socks5://%s:%s#%s' "${ip}" "${port}" "${name}"
            fi
            ;;
    esac
}

client_jq_program() {
    cat <<'JQPROG'
def client_outbound($n):
  if $n.type == "vless-reality" then
    { type: "vless", tag: "proxy", server: $ip, server_port: $n.port, uuid: $n.uuid,
      flow: "xtls-rprx-vision", packet_encoding: "xudp",
      tls: { enabled: true, server_name: $n.sni,
             utls: { enabled: true, fingerprint: "chrome" },
             reality: { enabled: true, public_key: $n.public_key, short_id: $n.short_id } } }
  elif $n.type == "anytls" then
    { type: "anytls", tag: "proxy", server: $n.domain, server_port: $n.port,
      password: $n.password,
      tls: { enabled: true, server_name: $n.domain } }
  elif $n.type == "shadowsocks" then
    { type: "shadowsocks", tag: "proxy", server: $ip, server_port: $n.port,
      method: $n.method, password: $n.password }
  else
    { type: "socks", tag: "proxy", server: $ip, server_port: $n.port, version: "5" }
    + ( if (($n.username // "") == "") then {}
        else { username: $n.username, password: $n.password } end )
  end;

{ log: { level: "info", timestamp: true },
  experimental: { cache_file: { enabled: true } },
  dns: { servers: [ { type: "tls", tag: "dns-proxy",  server: "8.8.8.8",   detour: "proxy" },
                    { type: "udp", tag: "dns-direct", server: "223.5.5.5", detour: "direct" } ],
         rules: [ { rule_set: [ "geosite-cn" ], action: "route", server: "dns-direct" } ],
         final: "dns-proxy",
         strategy: "ipv4_only" },
  http_clients: [ { tag: "http-proxy", detour: "proxy" } ],
  inbounds: [ { type: "tun", tag: "tun-in", interface_name: "tun0",
                address: [ "172.18.0.1/30", "fdfe:dcba:9876::1/126" ],
                auto_route: true, strict_route: true, stack: "system" } ],
  outbounds: [ (client_outbound(.) + { domain_resolver: "dns-direct" }),
               { type: "direct", tag: "direct" } ],
  route: {
    default_http_client: "http-proxy",
    default_domain_resolver: { server: "dns-direct" },
    rule_set: [ { type: "remote", tag: "geosite-cn", format: "binary",
                  url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
                  http_client: "http-proxy" },
                { type: "remote", tag: "geoip-cn", format: "binary",
                  url: "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
                  http_client: "http-proxy" } ],
    rules: [ { action: "sniff" },
             { protocol: "dns", action: "hijack-dns" },
             { ip_is_private: true, action: "route", outbound: "direct" },
             { rule_set: [ "geosite-cn", "geoip-cn" ], action: "route", outbound: "direct" } ],
    final: "proxy",
    auto_detect_interface: true
  } }
JQPROG
}

build_links() {
    require_store
    mkdir -p "${LINKS_DIR}"
    chmod 700 "${LINKS_DIR}"
    rm -f "${LINKS_DIR}"/*.txt "${LINKS_DIR}"/*.json 2>/dev/null || true

    local ip count i n id link
    ip=$(server_ip)
    count=$(node_count)
    : > "${LINKS_DIR}/all.txt"
    for (( i = 0; i < count; i++ )); do
        n=$(node_json_by_index "${i}")
        id=$(jq -r '.id' <<< "${n}")
        link=$(node_share_link "${n}" "${ip}")
        printf '%s\n' "${link}" > "${LINKS_DIR}/${id}.txt"
        printf '%s\n' "${link}" >> "${LINKS_DIR}/all.txt"
        jq --arg ip "${ip}" "$(client_jq_program)" <<< "${n}" > "${LINKS_DIR}/${id}.client.json"
    done
    chmod 600 "${LINKS_DIR}"/* 2>/dev/null || true
}

# 生成配置 + 链接 + 重启, 所有修改类操作的统一收口
apply_changes() {
    build_config
    build_links
    restart_and_verify
}

# ====== 展示 ======
print_nodes_table() {
    require_store
    local count
    count=$(node_count)
    echo
    if (( count == 0 )); then
        printf "${YELLOW}  当前没有任何节点, 请先新增节点${PLAIN}\n"
        return 0
    fi
    printf "${GREEN}"
    printf "  %-3s " "#"; pad_to "名称" 24; pad_to "协议" 16; printf "%-7s %s" "端口" "出站策略"
    printf "${PLAIN}\n"
    local i n
    for (( i = 0; i < count; i++ )); do
        n=$(node_json_by_index "${i}")
        printf "  %-3s " "$((i + 1))"
        pad_to "$(jq -r '.name' <<< "${n}")" 24
        pad_to "$(node_type_label "$(jq -r '.type' <<< "${n}")")" 16
        printf "%-7s " "$(jq -r '.port' <<< "${n}")"
        pad_to "$(node_route_label "${n}")" 0
        printf "\n"
    done
    return 0
}

show_node() {
    local n="$1"
    local type id ip link
    type=$(jq -r '.type' <<< "${n}")
    id=$(jq -r '.id' <<< "${n}")
    ip=$(server_ip)
    echo
    printf "${GREEN}════════════ %s (%s) ════════════${PLAIN}\n" \
        "$(jq -r '.name' <<< "${n}")" "$(node_type_label "${type}")"
    printf "  服务器 IP  : %s\n" "${ip}"
    printf "  端口       : %s\n" "$(jq -r '.port' <<< "${n}")"
    case "${type}" in
        vless-reality)
            printf "  UUID       : %s\n" "$(jq -r '.uuid' <<< "${n}")"
            printf "  Flow       : xtls-rprx-vision\n"
            printf "  SNI/域名   : %s\n" "$(jq -r '.sni' <<< "${n}")"
            printf "  指纹       : chrome\n"
            printf "  PublicKey  : %s\n" "$(jq -r '.public_key' <<< "${n}")"
            printf "  ShortID    : %s\n" "$(jq -r '.short_id' <<< "${n}")"
            ;;
        anytls)
            printf "  域名       : %s\n" "$(jq -r '.domain' <<< "${n}")"
            printf "  密码       : %s\n" "$(jq -r '.password' <<< "${n}")"
            printf "  证书提供商 : %s\n" "$(jq -r '.acme_provider' <<< "${n}")"
            printf "  ACME 邮箱  : %s\n" "$(jq -r '.email' <<< "${n}")"
            ;;
        shadowsocks)
            printf "  加密方式   : %s\n" "$(jq -r '.method' <<< "${n}")"
            printf "  密码       : %s\n" "$(jq -r '.password' <<< "${n}")"
            ;;
        socks)
            local u
            u=$(jq -r '.username // ""' <<< "${n}")
            if [[ -n "${u}" ]]; then
                printf "  用户名     : %s\n" "${u}"
                printf "  密码       : %s\n" "$(jq -r '.password' <<< "${n}")"
            else
                printf "  认证       : 无 (匿名)\n"
            fi
            ;;
    esac
    printf "  出站策略   : %s\n" "$(node_route_label "${n}")"
    if [[ "$(jq -r '.route.mode' <<< "${n}")" == "split" ]]; then
        local rs out
        while read -r rs out; do
            [[ -z "${rs}" ]] && continue
            printf "    - "; pad_to "$(ruleset_label "${rs}")" 42
            printf " => %s\n" "$(upstream_label "${out}")"
        done < <(jq -r '.route.rules[] | "\(.ruleset) \(.outbound)"' <<< "${n}")
        printf "    - "; pad_to "其余流量" 42
        printf " => 直连\n"
    fi

    link=""
    [[ -f "${LINKS_DIR}/${id}.txt" ]] && link=$(cat "${LINKS_DIR}/${id}.txt")
    if [[ -n "${link}" ]]; then
        echo
        printf "${GREEN}  分享链接:${PLAIN}\n"
        printf "${YELLOW}  %s${PLAIN}\n" "${link}"
        if command -v qrencode >/dev/null 2>&1; then
            echo
            printf "${GREEN}  二维码:${PLAIN}\n"
            qrencode -t ansiutf8 -m 1 "${link}"
        fi
    fi
    [[ -f "${LINKS_DIR}/${id}.client.json" ]] && \
        printf "${CYAN}  sing-box 客户端配置: ${PLAIN}%s\n" "${LINKS_DIR}/${id}.client.json"
    echo
}

show_all_nodes() {
    require_store
    local count i
    count=$(node_count)
    (( count == 0 )) && { warn "当前没有任何节点"; return 0; }
    for (( i = 0; i < count; i++ )); do
        show_node "$(node_json_by_index "${i}")"
    done
    printf "${GREEN}━━━━━━━━━━━━━ 客户端使用说明 ━━━━━━━━━━━━━${PLAIN}\n"
    printf "  ${CYAN}v2rayN / v2rayNG${PLAIN} : 复制分享链接 → 从剪贴板导入\n"
    printf "  ${CYAN}Shadowrocket    ${PLAIN} : 复制链接 → 打开 App 自动识别\n"
    printf "  ${CYAN}sing-box 客户端 ${PLAIN} : 使用 ${LINKS_DIR}/<节点>.client.json\n"
    printf "  ${CYAN}全部链接        ${PLAIN} : %s\n" "${LINKS_DIR}/all.txt"
    echo
}

# 让用户选一个节点, 结果写入全局 SELECTED_NODE_INDEX
select_node() {
    local prompt="${1:-选择节点}"
    require_store
    local count
    count=$(node_count)
    (( count == 0 )) && { warn "当前没有任何节点"; return 1; }
    print_nodes_table
    local c
    read -r -p "${prompt} [1-${count}]: " c
    if [[ ! "${c}" =~ ^[0-9]+$ ]] || (( c < 1 || c > count )); then
        warn "无效选项"; return 1
    fi
    SELECTED_NODE_INDEX=$((c - 1))
    return 0
}

# ====== Reality SNI 选择 ======
# 探测单个 IP 的 443 端口 (不带 SNI, 拿默认证书): 要求 TLS 1.3 + H2,
# 输出证书里的前几个非通配域名, 每行 "域名 IP"
probe_tls_host() {
    local addr="$1" out
    out=$(timeout 3 openssl s_client -connect "${addr}:443" -tls1_3 -alpn h2 </dev/null 2>/dev/null || true)
    [[ "${out}" == *"ALPN protocol: h2"* ]] || return 0
    printf '%s\n' "${out}" | openssl x509 -noout -text 2>/dev/null \
        | grep -oE 'DNS:[^,[:space:]]+' | sed 's/^DNS://' | grep -v '^\*' \
        | head -n 3 | awk -v ip="${addr}" '{print tolower($0), ip}' || true
    return 0
}

# 扫描本机所在 /24 网段, 找同机房的 TLS 1.3 + H2 站点做 Reality 借用目标 (思路同 XTLS/RealiTLScanner)。
# 只保留"域名确实解析回本网段 + 证书对该域名有效"的候选, 结果写入全局 SCANNED_SNI_LIST / SNI_SAME_DC
SCANNED_SNI_LIST=()
declare -A SNI_SAME_DC=()
scan_same_dc_sni() {
    local ip="$1"
    SCANNED_SNI_LIST=(); SNI_SAME_DC=()
    if [[ ! "${ip}" =~ ^([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\.([0-9]{1,3})$ ]]; then
        warn "公网 IP 不是 IPv4, 跳过同机房扫描"
        return 0
    fi
    local prefix="${BASH_REMATCH[1]}" self="${BASH_REMATCH[2]}"
    log "扫描同网段 ${prefix}.0/24 的 443 端口, 寻找同机房站点 (并发 32, 约半分钟)..."

    local tmpd h running=0
    tmpd=$(mktemp -d)
    for (( h = 1; h <= 254; h++ )); do
        if [[ "${h}" == "${self}" ]]; then continue; fi
        printf "\r  %d/254" "${h}" >&2
        probe_tls_host "${prefix}.${h}" > "${tmpd}/${h}" &
        running=$((running + 1))
        if (( running >= 32 )); then
            wait -n 2>/dev/null || true
            running=$((running - 1))
        fi
    done
    wait
    printf "\r%-40s\r" " " >&2

    local cands d addr resolved r matched
    cands=$(cat "${tmpd}"/* 2>/dev/null | awk '!seen[$1]++' | head -n 30 || true)
    rm -rf "${tmpd}"
    while read -r d addr; do
        [[ -n "${d}" && "${d}" == *.* ]] || continue
        # 域名必须解析回本网段, 否则 Reality 握手会被转发到别处, 失去"同机房"的意义
        resolved=$(getent ahostsv4 "${d}" 2>/dev/null | awk '{print $1}' | sort -u || true)
        matched=0
        for r in ${resolved}; do
            if [[ "${r}" == "${prefix}."* ]]; then matched=1; fi
        done
        (( matched == 1 )) || continue
        sni_usable "${d}" || continue
        SNI_SAME_DC["${d}"]="${addr}"
        SCANNED_SNI_LIST+=("${d}")
    done <<< "${cands}"

    if (( ${#SCANNED_SNI_LIST[@]} > 0 )); then
        ok "找到 ${#SCANNED_SNI_LIST[@]} 个同机房候选"
    else
        warn "同网段没有合适的站点, 改用内置候选 (同 ASN 的会优先)"
    fi
}

# 候选是否满足 Reality 目标要求: TLS 1.3 + X25519 + H2, 证书有效且匹配域名
sni_usable() {
    local d="$1" out
    out=$(timeout 3 openssl s_client -connect "${d}:443" -servername "${d}" -verify_hostname "${d}" \
        -tls1_3 -groups X25519 -alpn h2 </dev/null 2>/dev/null || true)
    [[ "${out}" == *"Verify return code: 0 (ok)"* && "${out}" == *"ALPN protocol: h2"* ]]
}

# 纯 TCP + TLS 握手耗时 (ms): 扣掉 DNS, 不受 HTTP 响应快慢影响; 握手失败输出空
sni_handshake_ms() {
    local d="$1" t_dns="" t_tls=""
    read -r t_dns t_tls < <(curl -sI -o /dev/null --tlsv1.3 --connect-timeout 3 --max-time 3 \
        -w '%{time_namelookup} %{time_appconnect}\n' "https://${d}/" 2>/dev/null || true) || true
    awk -v a="${t_dns:-0}" -v b="${t_tls:-0}" 'BEGIN { if (b > 0) printf "%d", (b - a) * 1000 }'
}

# 串行测速 (并发会因 fork+CPU 抢占让测量虚高)
# 排序: 同机房 > 同 ASN > 其他, 同一档内按握手延迟升序; 结果存到全局数组 SORTED_SNI_LIST
SORTED_SNI_LIST=()
test_sni_latency() {
    local sites=("$@")
    local total=${#sites[@]}
    local vps_asn
    vps_asn=$(server_asn)
    log "TLS 1.3 + H2 握手测速 (${total} 个候选, 单个超时 3s, 串行)..."
    if [[ -n "${vps_asn}" ]]; then
        log "本机 ${vps_asn}, 与之相同 ASN 的候选会排在前面"
    else
        warn "未能识别本机 ASN, 仅按延迟排序"
    fi

    local results=()
    local d ms i=0 rank tag dip dasn
    for d in "${sites[@]}"; do
        i=$((i+1))
        printf "\r  %d/%d  %-46s" "${i}" "${total}" "${d}" >&2
        ms=""
        if sni_usable "${d}"; then
            ms=$(sni_handshake_ms "${d}")
        fi
        if [[ -n "${ms}" ]]; then
            # 测完延迟再查 ASN, 避免把查询耗时算进握手延迟
            rank=2; tag="-"
            if [[ -n "${SNI_SAME_DC[${d}]:-}" ]]; then
                rank=0; tag="同机房"
            elif [[ -n "${vps_asn}" ]]; then
                dip=$(getent ahostsv4 "${d}" 2>/dev/null | awk 'NR==1 {print $1}' || true)
                dasn=""
                if [[ -n "${dip}" ]]; then
                    dasn=$(ip_asn "${dip}")
                fi
                if [[ -n "${dasn}" && "${dasn}" == "${vps_asn}" ]]; then
                    rank=1; tag="同ASN"
                fi
            fi
            results+=("OK ${rank} ${ms} ${tag} ${d}")
        else
            results+=("FAIL 9 999999 - ${d}")
        fi
    done
    printf "\r%-80s\r" " " >&2

    SORTED_SNI_LIST=()
    local sorted
    sorted=$(printf '%s\n' "${results[@]}" | sort -k1,1 -k2,2n -k3,3n)

    echo
    printf "${GREEN}━━ TLS 1.3 测速结果 (同机房 > 同 ASN > 其他, 同档按延迟) ━━${PLAIN}\n"
    local ok_idx=0 status _ m_s tg dom
    while read -r status _ m_s tg dom; do
        if [[ "${status}" == "OK" ]]; then
            ok_idx=$((ok_idx+1))
            [[ "${tg}" == "-" ]] && tg=""
            printf "  ${GREEN}%2d${PLAIN}) %-44s ${GREEN}%5d ms${PLAIN}  ${CYAN}%s${PLAIN}\n" \
                "${ok_idx}" "${dom}" "${m_s}" "${tg}"
            SORTED_SNI_LIST+=("${dom}")
        fi
    done <<< "${sorted}"
    while read -r status _ m_s tg dom; do
        if [[ "${status}" == "FAIL" ]]; then
            printf "  ${YELLOW}--${PLAIN}) %-44s ${RED}不可达 / 不满足 TLS1.3+H2+X25519${PLAIN}\n" "${dom}"
        fi
    done <<< "${sorted}"

    if (( ${#SORTED_SNI_LIST[@]} == 0 )); then
        warn "全部候选都不可达, 网络可能有问题"
        return 1
    fi
    return 0
}

# 让用户从候选 / 测速 / 自定义中选 SNI; 把结果赋给全局变量 SNI
ask_sni_choice() {
    echo
    printf "${CYAN}Reality 借用 SNI 域名 (TLS 1.3 + H2):${PLAIN}\n"
    local i=1 s
    for s in "${DEFAULT_SNI_LIST[@]}"; do
        printf "  ${GREEN}%2d${PLAIN}) %s\n" "${i}" "${s}"
        i=$((i+1))
    done
    printf "  ${GREEN} t${PLAIN}) 扫描同机房站点 + 全部测速后再选 (推荐, 同机房 > 同 ASN > 其他)\n"
    printf "  ${GREEN} q${PLAIN}) 只测速上面的内置候选 (跳过扫描, 更快)\n"
    printf "  ${GREEN} c${PLAIN}) 自定义 (输入任意域名)\n"

    local n=${#DEFAULT_SNI_LIST[@]}
    local choice
    read -r -p "选择 [1-${n}/t/q/c, 默认 t]: " choice
    choice=${choice:-t}

    if [[ "${choice,,}" == "t" || "${choice,,}" == "q" ]]; then
        SCANNED_SNI_LIST=(); SNI_SAME_DC=()
        if [[ "${choice,,}" == "t" ]]; then
            scan_same_dc_sni "$(server_ip)"
        fi
        local cands=("${DEFAULT_SNI_LIST[@]}")
        if (( ${#SCANNED_SNI_LIST[@]} > 0 )); then
            cands=("${SCANNED_SNI_LIST[@]}" "${cands[@]}")
        fi
        if test_sni_latency "${cands[@]}"; then
            local m=${#SORTED_SNI_LIST[@]}
            read -r -p "从测速结果选 [1-${m}, 默认 1]: " choice
            choice=${choice:-1}
            if [[ "${choice}" =~ ^[0-9]+$ ]] && (( choice >= 1 && choice <= m )); then
                SNI="${SORTED_SNI_LIST[$((choice-1))]}"
            else
                die "无效选项"
            fi
        else
            die "无候选可达, 请检查网络"
        fi
    elif [[ "${choice}" == "c" || "${choice}" == "C" ]]; then
        read -r -p "自定义 SNI 域名: " SNI
    elif [[ "${choice}" =~ ^[0-9]+$ ]] && (( choice >= 1 && choice <= n )); then
        SNI="${DEFAULT_SNI_LIST[$((choice-1))]}"
    else
        die "无效选项"
    fi
    [[ -n "${SNI}" ]] || die "SNI 不能为空"
    ok "已选择 SNI: ${SNI}"
}

# ====== AnyTLS 辅助 ======
# 随机生成混淆填充参数（以规避全局静态的流量指纹特征）
generate_random_padding_scheme() {
    local stop_val=8
    local p0_val p1_min p1_max
    p0_val=$(shuf -i 15-45 -n 1)
    p1_min=$(shuf -i 70-130 -n 1)
    p1_max=$(shuf -i 350-450 -n 1)

    local p2_min1 p2_max1 p2_min2 p2_max2
    p2_min1=$(shuf -i 350-420 -n 1)
    p2_max1=$(shuf -i 480-550 -n 1)
    p2_min2=$(shuf -i 450-520 -n 1)
    p2_max2=$(shuf -i 950-1050 -n 1)

    local p3_min1 p3_min2 p3_max2
    p3_min1=$(shuf -i 5-15 -n 1)
    p3_min2=$(shuf -i 450-550 -n 1)
    p3_max2=$(shuf -i 900-1100 -n 1)

    local p4_min p4_max p5_min p5_max p6_min p6_max p7_min p7_max
    p4_min=$(shuf -i 400-600 -n 1); p4_max=$(shuf -i 900-1200 -n 1)
    p5_min=$(shuf -i 400-600 -n 1); p5_max=$(shuf -i 900-1200 -n 1)
    p6_min=$(shuf -i 400-600 -n 1); p6_max=$(shuf -i 900-1200 -n 1)
    p7_min=$(shuf -i 400-600 -n 1); p7_max=$(shuf -i 900-1200 -n 1)

    jq -nc --arg s "stop=${stop_val}" \
        --arg p0 "0=${p0_val}-${p0_val}" \
        --arg p1 "1=${p1_min}-${p1_max}" \
        --arg p2 "2=${p2_min1}-${p2_max1},c,${p2_min2}-${p2_max2},c,${p2_min2}-${p2_max2},c,${p2_min2}-${p2_max2},c,${p2_min2}-${p2_max2}" \
        --arg p3 "3=${p3_min1}-${p3_min1},${p3_min2}-${p3_max2}" \
        --arg p4 "4=${p4_min}-${p4_max}" \
        --arg p5 "5=${p5_min}-${p5_max}" \
        --arg p6 "6=${p6_min}-${p6_max}" \
        --arg p7 "7=${p7_min}-${p7_max}" \
        '[$s,$p0,$p1,$p2,$p3,$p4,$p5,$p6,$p7]'
}

# 校验域名解析 (含 Cloudflare 小云朵提示)
validate_domain_dns() {
    local domain="$1"
    local vps_ip="$2"
    log "正在检测域名解析..."

    local resolved_ip=""
    resolved_ip=$(getent ahostsv4 "${domain}" 2>/dev/null | head -n 1 | awk '{print $1}' || true)
    if [[ -z "${resolved_ip}" ]]; then
        resolved_ip=$(curl -fsSL --max-time 5 -H "accept: application/dns-json" \
            "https://1.1.1.1/dns-query?name=${domain}&type=A" 2>/dev/null \
            | jq -r '.Answer[0].data' 2>/dev/null || true)
    fi
    resolved_ip=$(printf '%s' "${resolved_ip}" | tr -d '[:space:]' | sed 's/null//g')

    if [[ -z "${resolved_ip}" ]]; then
        warn "域名 ${domain} 未检测到有效的解析记录，请确保已添加 A 记录指向 ${vps_ip}"
        local force_choice
        read -r -p "是否强制继续？[y/N]: " force_choice
        [[ "${force_choice,,}" == "y" ]] || die "已取消"
    elif [[ "${resolved_ip}" != "${vps_ip}" ]]; then
        warn "域名 ${domain} 解析到 [${resolved_ip}]，与本机公网 IP [${vps_ip}] 不符！"
        warn "如果使用 Cloudflare，请关闭 Proxy（小云朵），保持 DNS Only（灰色云朵），否则 ACME 证书申请会失败。"
        local force_choice
        read -r -p "是否强制继续？[y/N]: " force_choice
        [[ "${force_choice,,}" == "y" ]] || die "已取消"
    else
        ok "域名解析校验成功！[${resolved_ip}]"
    fi
}

# ====== 上游出口 (中转目的地) ======
# 解析 ss:// / socks:// / vless:// / anytls:// 链接, 结果写入全局 UP_* 变量
parse_relay_link() {
    local url="$1"
    local body userinfo hostport query hostport_query decoded_body
    UP_TYPE=""; UP_HOST=""; UP_PORT=""; UP_USER=""; UP_PASS=""
    UP_UUID=""; UP_SNI=""; UP_PBK=""; UP_SID=""
    case "${url}" in
        ss://*)
            body="${url#ss://}"
            body="${body%%#*}"
            body="${body%%\?*}"

            if [[ "${body}" == *"@"* ]]; then
                userinfo="${body%@*}"
                hostport="${body##*@}"
                if [[ "${userinfo}" == *":"* ]]; then
                    # 明文 format: method:password@host:port
                    UP_USER="${userinfo%%:*}"
                    UP_PASS=$(urldecode "${userinfo#*:}")
                else
                    # SIP002: base64url(method:password)@host:port (先 URL 解码再 base64, 解出的是原文)
                    decoded_body=$(b64decode "$(urldecode "${userinfo}")")
                    if [[ "${decoded_body}" == *":"* ]]; then
                        UP_USER="${decoded_body%%:*}"
                        UP_PASS="${decoded_body#*:}"
                    else
                        return 1
                    fi
                fi
                UP_HOST="${hostport%:*}"
                UP_PORT="${hostport##*:}"
            else
                # 整体 base64: base64(method:password@host:port)
                decoded_body=$(b64decode "${body}")
                if [[ "${decoded_body}" == *"@"* && "${decoded_body}" == *":"* ]]; then
                    userinfo="${decoded_body%@*}"
                    hostport="${decoded_body##*@}"
                    UP_USER="${userinfo%%:*}"
                    UP_PASS="${userinfo#*:}"
                    UP_HOST="${hostport%:*}"
                    UP_PORT="${hostport##*:}"
                else
                    return 1
                fi
            fi
            UP_HOST="${UP_HOST#[}"; UP_HOST="${UP_HOST%]}"
            UP_TYPE="shadowsocks"
            ;;
        socks://*|socks5://*)
            body="${url#*://}"
            body="${body%%#*}"
            body="${body%%\?*}"
            if [[ "${body}" == *"@"* ]]; then
                userinfo="${body%@*}"
                hostport="${body##*@}"
                if [[ "${userinfo}" != *":"* ]]; then
                    # 可能是 base64(user:pass)
                    decoded_body=$(b64decode "${userinfo}")
                    [[ "${decoded_body}" == *":"* ]] && userinfo="${decoded_body}"
                fi
                UP_USER=$(urldecode "${userinfo%%:*}")
                UP_PASS=$(urldecode "${userinfo#*:}")
            else
                hostport="${body}"
            fi
            UP_HOST="${hostport%:*}"
            UP_PORT="${hostport##*:}"
            UP_HOST="${UP_HOST#[}"; UP_HOST="${UP_HOST%]}"
            UP_TYPE="socks"
            ;;
        vless://*)
            body="${url#vless://}"
            body="${body%%#*}"
            [[ "${body}" == *"@"* ]] || return 1
            userinfo="${body%%@*}"
            hostport_query="${body#*@}"
            UP_UUID="${userinfo}"
            hostport="${hostport_query%%\?*}"
            query="${hostport_query#*\?}"
            UP_HOST="${hostport%:*}"
            UP_PORT="${hostport##*:}"
            UP_HOST="${UP_HOST#[}"; UP_HOST="${UP_HOST%]}"
            UP_TYPE="vless"
            UP_SNI=$(tr '&' '\n' <<< "${query}" | awk -F= '$1=="sni"{print $2; exit}')
            UP_PBK=$(tr '&' '\n' <<< "${query}" | awk -F= '$1=="pbk"{print $2; exit}')
            UP_SID=$(tr '&' '\n' <<< "${query}" | awk -F= '$1=="sid"{print $2; exit}')
            [[ -z "${UP_PBK}" || -z "${UP_SID}" ]] && return 1
            ;;
        anytls://*)
            body="${url#anytls://}"
            body="${body%%#*}"
            query=""
            if [[ "${body}" == *"?"* ]]; then
                query="${body#*\?}"
                body="${body%%\?*}"
            fi
            [[ "${body}" == *"@"* ]] || return 1
            UP_PASS=$(urldecode "${body%@*}")
            hostport="${body##*@}"
            UP_HOST="${hostport%:*}"
            UP_PORT="${hostport##*:}"
            UP_HOST="${UP_HOST#[}"; UP_HOST="${UP_HOST%]}"
            UP_TYPE="anytls"
            [[ -n "${query}" ]] && UP_SNI=$(tr '&' '\n' <<< "${query}" | awk -F= '$1=="sni"{print $2; exit}')
            [[ -z "${UP_SNI}" ]] && UP_SNI="${UP_HOST}"
            ;;
        *) return 1 ;;
    esac
    [[ "${UP_PORT}" =~ ^[0-9]+$ ]] || return 1
    [[ -n "${UP_HOST}" ]] || return 1
    return 0
}

print_upstreams_table() {
    local count
    count=$(upstream_count)
    if (( count == 0 )); then
        printf "${YELLOW}  当前没有配置任何上游出口${PLAIN}\n"
        return 0
    fi
    printf "${GREEN}"
    printf "  %-3s " "#"; pad_to "名称" 22; pad_to "协议" 14; printf "地址"
    printf "${PLAIN}\n"
    local i u
    for (( i = 0; i < count; i++ )); do
        u=$(jq -r --argjson i "${i}" '.upstreams[$i]' "${STORE_FILE}")
        printf "  %-3s " "$((i + 1))"
        pad_to "$(jq -r '.name' <<< "${u}")" 22
        pad_to "$(jq -r '.type' <<< "${u}")" 14
        printf "%s:%s\n" "$(jq -r '.host' <<< "${u}")" "$(jq -r '.port' <<< "${u}")"
    done
    return 0
}

# 交互创建一个上游出口, 成功后把它的 tag 打印到 stdout
create_upstream() {
    echo >&2
    printf "${CYAN}上游连接信息输入方式:${PLAIN}\n" >&2
    printf "  ${GREEN}1${PLAIN}) 粘贴现成链接 (ss:// / socks:// / vless:// / anytls://)\n" >&2
    printf "  ${GREEN}2${PLAIN}) 手动填写字段 (类型/地址/端口/密码 等)\n" >&2
    local mode
    read -r -p "选择 [1-2, 默认 1]: " mode
    mode=${mode:-1}

    local parsed=0 url
    if [[ "${mode}" == "1" ]]; then
        read -r -p "粘贴上游链接: " url
        url="${url//[[:space:]]/}"
        if parse_relay_link "${url}"; then
            ok "已识别: ${UP_TYPE} → ${UP_HOST}:${UP_PORT}" >&2
            parsed=1
        else
            warn "链接解析失败, 进入手动模式" >&2
        fi
    fi

    if (( parsed == 0 )); then
        echo >&2
        printf "${CYAN}上游代理类型:${PLAIN}\n" >&2
        printf "  1) shadowsocks\n  2) socks5\n  3) http\n  4) vless+reality\n  5) anytls\n" >&2
        local c
        read -r -p "选择 [1-5, 默认 1]: " c
        c=${c:-1}
        case "${c}" in
            1) UP_TYPE="shadowsocks" ;;
            2) UP_TYPE="socks" ;;
            3) UP_TYPE="http" ;;
            4) UP_TYPE="vless" ;;
            5) UP_TYPE="anytls" ;;
            *) die "无效选项" ;;
        esac
        UP_USER=""; UP_PASS=""; UP_UUID=""; UP_SNI=""; UP_PBK=""; UP_SID=""
        read -r -p "上游服务器地址 (域名或 IP): " UP_HOST
        read -r -p "上游端口: " UP_PORT
        [[ "${UP_PORT}" =~ ^[0-9]+$ ]] || die "端口必须是数字"
        case "${UP_TYPE}" in
            socks|http)
                read -r -p "用户名 (可留空): " UP_USER
                if [[ -n "${UP_USER}" ]]; then
                    read -r -s -p "密码: " UP_PASS; echo >&2
                fi
                ;;
            shadowsocks)
                read -r -p "加密方式 (如 2022-blake3-aes-128-gcm / aes-128-gcm): " UP_USER
                read -r -s -p "密码: " UP_PASS; echo >&2
                ;;
            vless)
                read -r -p "上游 UUID: " UP_UUID
                read -r -p "上游 SNI: " UP_SNI
                read -r -p "上游 PublicKey (pbk): " UP_PBK
                read -r -p "上游 ShortID  (sid): " UP_SID
                ;;
            anytls)
                read -r -s -p "密码: " UP_PASS; echo >&2
                read -r -p "SNI (回车用服务器地址 ${UP_HOST}): " UP_SNI
                UP_SNI=${UP_SNI:-${UP_HOST}}
                ;;
        esac
    fi

    # 已存在相同 host:port 的出口则直接复用, 避免重复
    local exist
    exist=$(jq -r --arg h "${UP_HOST}" --argjson p "${UP_PORT}" \
        'first(.upstreams[] | select(.host == $h and .port == $p) | .tag) // ""' "${STORE_FILE}")
    if [[ -n "${exist}" ]]; then
        ok "已存在指向 ${UP_HOST}:${UP_PORT} 的出口, 直接复用" >&2
        printf '%s' "${exist}"
        return 0
    fi

    local name tag
    read -r -p "为该出口起个名字 [回车默认 ${UP_HOST}]: " name
    name=${name:-${UP_HOST}}
    tag=$(next_upstream_tag)

    store_update \
        --arg tag "${tag}" --arg name "${name}" --arg type "${UP_TYPE}" \
        --arg host "${UP_HOST}" --argjson port "${UP_PORT}" \
        --arg method "${UP_USER}" --arg username "${UP_USER}" --arg password "${UP_PASS}" \
        --arg uuid "${UP_UUID}" --arg sni "${UP_SNI}" \
        --arg pbk "${UP_PBK}" --arg sid "${UP_SID}" \
        '.upstreams += [ {tag: $tag, name: $name, type: $type, host: $host, port: $port}
                         + (if $type == "shadowsocks" then {method: $method, password: $password}
                            elif $type == "vless" then {uuid: $uuid, sni: $sni, public_key: $pbk, short_id: $sid}
                            elif $type == "anytls" then {password: $password, sni: $sni}
                            else {username: $username, password: $password} end) ]'
    ok "已新增上游出口: ${name} (${tag})" >&2
    printf '%s' "${tag}"
}

# 选择一个上游出口 (可新建), tag 打印到 stdout
select_upstream() {
    local prompt="${1:-选择上游出口}"
    local count
    count=$(upstream_count)
    if (( count == 0 )); then
        log "尚未配置上游出口, 现在创建一个" >&2
        create_upstream
        return 0
    fi
    echo >&2
    print_upstreams_table >&2
    printf "  ${GREEN}%2d${PLAIN}) 新建上游出口\n" $((count + 1)) >&2
    local c
    read -r -p "${prompt} [1-$((count + 1)), 默认 1]: " c
    c=${c:-1}
    if [[ "${c}" =~ ^[0-9]+$ ]] && (( c >= 1 && c <= count )); then
        jq -r --argjson i "$((c - 1))" '.upstreams[$i].tag' "${STORE_FILE}"
        return 0
    elif [[ "${c}" =~ ^[0-9]+$ ]] && (( c == count + 1 )); then
        create_upstream
        return 0
    fi
    die "无效选项"
}

# ====== 节点出站策略交互 ======
# 结果写入全局 ROUTE_JSON
ask_node_route() {
    local current="${1:-}"
    echo
    printf "${CYAN}该节点的出站策略 (流量从本机如何离开):${PLAIN}\n"
    printf "  ${GREEN}1${PLAIN}) 直连出站 (本机就是落地, 推荐)\n"
    printf "  ${GREEN}2${PLAIN}) 全量中转 (该节点所有流量都发往某个上游出口)\n"
    printf "  ${GREEN}3${PLAIN}) 规则分流 (默认直连, 指定规则集走上游出口)\n"
    [[ -n "${current}" ]] && printf "  ${YELLOW}当前: %s${PLAIN}\n" "${current}"
    local c
    read -r -p "选择 [1-3, 默认 1]: " c
    c=${c:-1}
    case "${c}" in
        1) ROUTE_JSON='{"mode":"direct"}' ;;
        2)
            local tag
            tag=$(select_upstream "该节点的全量中转出口")
            [[ -n "${tag}" ]] || die "未选择上游出口"
            ROUTE_JSON=$(jq -nc --arg t "${tag}" '{mode:"upstream", outbound:$t}')
            ;;
        3) ask_split_rules ;;
        *) ROUTE_JSON='{"mode":"direct"}' ;;
    esac
}

ask_split_rules() {
    echo
    printf "${CYAN}选择需要分流到上游出口的规则集 (多选用逗号分隔, 例如 1,2):${PLAIN}\n"
    printf "  ${GREEN}1${PLAIN}) AI 平台 (ai, 含 OpenAI / Claude / ChatGPT 等)\n"
    printf "  ${GREEN}2${PLAIN}) 谷歌服务 (google)\n"
    printf "  ${GREEN}3${PLAIN}) Anthropic (anthropic, 独立 Claude 规则)\n"
    printf "  ${GREEN}4${PLAIN}) Telegram\n"
    printf "  ${GREEN}5${PLAIN}) YouTube\n"
    printf "  ${GREEN}6${PLAIN}) Netflix\n"
    printf "  ${GREEN}7${PLAIN}) Disney+\n"
    printf "  ${GREEN}8${PLAIN}) GitHub\n"
    printf "  ${GREEN}9${PLAIN}) 自定义规则集名称\n"

    local choices
    read -r -p "选择 [默认 1,2]: " choices
    choices=${choices:-1,2}

    local selected=() choice_arr c
    IFS=',' read -ra choice_arr <<< "${choices}"
    for c in "${choice_arr[@]}"; do
        c=$(tr -d '[:space:]' <<< "${c}")
        case "${c}" in
            1) selected+=("ai") ;;
            2) selected+=("google") ;;
            3) selected+=("anthropic") ;;
            4) selected+=("telegram") ;;
            5) selected+=("youtube") ;;
            6) selected+=("netflix") ;;
            7) selected+=("disney") ;;
            8) selected+=("github") ;;
            9)
                local custom_rules custom_arr cr
                read -r -p "输入自定义 ruleset 名称 (多个用逗号分隔, 如 spotify,steam): " custom_rules
                IFS=',' read -ra custom_arr <<< "${custom_rules}"
                for cr in "${custom_arr[@]}"; do
                    cr=$(tr -d '[:space:]' <<< "${cr}")
                    [[ -n "${cr}" ]] && selected+=("${cr}")
                done
                ;;
        esac
    done
    if (( ${#selected[@]} == 0 )); then
        warn "未选择任何规则集，默认使用 ai,google"
        selected=("ai" "google")
    fi

    local main_tag
    main_tag=$(select_upstream "以上规则集走哪个上游出口")
    [[ -n "${main_tag}" ]] || die "未选择上游出口"

    # Anthropic 独立出口: 单独把 Claude 流量丢到另一个 VPS
    local ant_tag="" yn
    echo
    printf "${CYAN}是否为 Anthropic (Claude) 指定另一个独立出口?${PLAIN}\n"
    printf "  ${GREEN}选 y${PLAIN}: Anthropic 流量走单独的 VPS (优先级高于上面的规则集)\n"
    printf "  ${GREEN}选 n${PLAIN}: Anthropic 跟随上面的规则集\n"
    read -r -p "[y/N]: " yn
    if [[ "${yn,,}" == "y" ]]; then
        ant_tag=$(select_upstream "Anthropic 独立出口")
        [[ -n "${ant_tag}" ]] || die "未选择 Anthropic 独立出口"
    fi

    local rules_json
    rules_json=$(printf '%s\n' "${selected[@]}" \
        | jq -R . | jq -sc --arg t "${main_tag}" --arg ant "${ant_tag}" \
            '[ .[] | select(length > 0) | select(. != "anthropic" or $ant == "") | {ruleset: ., outbound: $t} ]
             | (if $ant == "" then . else [ {ruleset: "anthropic", outbound: $ant} ] + . end)')
    ROUTE_JSON=$(jq -nc --argjson r "${rules_json}" '{mode:"split", rules:$r}')
    ok "已配置分流规则"
}

# ====== 新增节点 ======
# Reality 默认端口: 优先 REALITY_DEFAULT_PORT; 已被占用则输出空, 由 ask_port 随机挑一个高位端口
reality_default_port() {
    if is_port_in_use "${REALITY_DEFAULT_PORT}" || is_port_taken_by_node "${REALITY_DEFAULT_PORT}"; then
        return 0
    fi
    printf '%s' "${REALITY_DEFAULT_PORT}"
}

# 生成 Reality 密钥对, 结果写入全局 REALITY_PRIV / REALITY_PUB
gen_reality_keypair() {
    local keypair
    keypair=$("${BIN_PATH}" generate reality-keypair)
    REALITY_PRIV=$(awk '/PrivateKey/ {print $2}' <<< "${keypair}")
    REALITY_PUB=$(awk '/PublicKey/ {print $2}' <<< "${keypair}")
    [[ -n "${REALITY_PRIV}" && -n "${REALITY_PUB}" ]] || die "生成 Reality 密钥对失败"
}

default_node_name() {
    local role="$1" region host_tag
    region=$(server_region)
    host_tag=$(printf '%s' "${HOSTNAME%%.*}" | tr -cd 'A-Za-z0-9-' | cut -c1-12)
    [[ -n "${host_tag}" ]] || host_tag=$(openssl rand -hex 2)
    printf '%s-%s%s' "${role}" "${region:+${region}-}" "${host_tag}"
}

ask_node_name() {
    local role="$1" default_name in_name
    default_name=$(default_node_name "${role}")
    read -r -p "节点备注名 [回车默认 ${default_name}]: " in_name
    NODE_NAME=${in_name:-${default_name}}
}

add_node() {
    require_store
    echo
    printf "${CYAN}选择要新增的节点协议:${PLAIN}\n"
    printf "  ${GREEN}1${PLAIN}) VLESS + Reality + Vision  (免域名免证书, 客户端直连首选)\n"
    printf "  ${GREEN}2${PLAIN}) AnyTLS                    (需域名, 内置 ACME 自动证书)\n"
    printf "  ${GREEN}3${PLAIN}) Shadowsocks-2022          (服务器间中转 / 落地首选)\n"
    printf "  ${GREEN}4${PLAIN}) SOCKS5                    (无加密, 仅在可信链路使用)\n"
    local c
    read -r -p "选择 [1-4, 默认 1]: " c
    c=${c:-1}

    local id node_json
    id=$(next_node_id)
    PORT=""; NODE_NAME=""; ROUTE_JSON=""; SNI=""

    case "${c}" in
        1)
            ask_node_name "Reality"
            ask_port "监听端口" "$(reality_default_port)"
            ask_sni_choice
            local uuid in_uuid short_id
            uuid=$("${BIN_PATH}" generate uuid)
            read -r -p "UUID [回车默认自动生成 ${uuid}]: " in_uuid
            uuid=${in_uuid:-${uuid}}
            short_id=$(random_short_id)
            gen_reality_keypair
            ask_node_route
            node_json=$(jq -nc --arg id "${id}" --arg name "${NODE_NAME}" --argjson port "${PORT}" \
                --arg uuid "${uuid}" --arg sni "${SNI}" --arg sid "${short_id}" \
                --arg priv "${REALITY_PRIV}" --arg pub "${REALITY_PUB}" --argjson route "${ROUTE_JSON}" \
                '{id:$id, name:$name, type:"vless-reality", port:$port, uuid:$uuid, sni:$sni,
                  short_id:$sid, private_key:$priv, public_key:$pub, route:$route}')
            ;;
        2)
            ask_node_name "AnyTLS"
            local domain email provider pass random_pass padding prov_choice
            read -r -p "解析到本机的域名: " domain
            domain="${domain//[[:space:]]/}"
            [[ -n "${domain}" ]] || die "域名不能为空"
            if jq -e --arg d "${domain}" 'any(.nodes[]; .domain == $d)' "${STORE_FILE}" >/dev/null; then
                die "域名 ${domain} 已被其它节点使用"
            fi
            validate_domain_dns "${domain}" "$(server_ip)"
            ask_port "AnyTLS 监听端口" 443
            if [[ "${PORT}" != "443" ]]; then
                warn "端口不是 443，ACME 将使用 HTTP-01 验证，请确保本机 80 端口可用"
                is_port_in_use 80 && warn "检测到 80 端口已被占用，证书申请期间请停止 Nginx/Apache/Caddy"
            fi
            read -r -p "ACME 联系邮箱 [回车默认 admin@${domain}]: " email
            email="${email//[[:space:]]/}"
            email=${email:-admin@${domain}}
            printf "${CYAN}ACME 证书颁发机构:${PLAIN}\n  1) Let's Encrypt (推荐)\n  2) ZeroSSL\n"
            read -r -p "选择 [1-2, 默认 1]: " prov_choice
            [[ "${prov_choice:-1}" == "2" ]] && provider="zerossl" || provider="letsencrypt"
            random_pass=$(openssl rand -base64 12 | tr -d '/+=')
            read -r -p "连接密码 [回车默认随机 ${random_pass}]: " pass
            pass="${pass//[[:space:]]/}"
            pass=${pass:-${random_pass}}
            padding=$(generate_random_padding_scheme)
            ask_node_route
            node_json=$(jq -nc --arg id "${id}" --arg name "${NODE_NAME}" --argjson port "${PORT}" \
                --arg domain "${domain}" --arg email "${email}" --arg provider "${provider}" \
                --arg pass "${pass}" --argjson padding "${padding}" --argjson route "${ROUTE_JSON}" \
                '{id:$id, name:$name, type:"anytls", port:$port, domain:$domain, email:$email,
                  acme_provider:$provider, password:$pass, padding_scheme:$padding, route:$route}')
            ;;
        3)
            ask_node_name "SS"
            ask_port "监听端口"
            local method m_choice pass
            printf "${CYAN}加密方式:${PLAIN}\n"
            printf "  1) 2022-blake3-aes-128-gcm (推荐)\n  2) 2022-blake3-aes-256-gcm\n  3) aes-128-gcm\n  4) chacha20-ietf-poly1305\n"
            read -r -p "选择 [1-4, 默认 1]: " m_choice
            case "${m_choice:-1}" in
                2) method="2022-blake3-aes-256-gcm"; pass=$(openssl rand -base64 32) ;;
                3) method="aes-128-gcm";             pass=$(openssl rand -base64 16) ;;
                4) method="chacha20-ietf-poly1305";  pass=$(openssl rand -base64 32) ;;
                *) method="2022-blake3-aes-128-gcm"; pass=$(openssl rand -base64 16) ;;
            esac
            local in_pass
            read -r -p "密码 [回车默认随机生成]: " in_pass
            pass=${in_pass:-${pass}}
            ask_node_route
            node_json=$(jq -nc --arg id "${id}" --arg name "${NODE_NAME}" --argjson port "${PORT}" \
                --arg method "${method}" --arg pass "${pass}" --argjson route "${ROUTE_JSON}" \
                '{id:$id, name:$name, type:"shadowsocks", port:$port, method:$method,
                  password:$pass, route:$route}')
            ;;
        4)
            ask_node_name "SOCKS"
            ask_port "监听端口"
            local user pass
            read -r -p "用户名 [回车默认 relay, 留空 - 表示不鉴权]: " user
            user=${user:-relay}
            [[ "${user}" == "-" ]] && user=""
            if [[ -n "${user}" ]]; then
                pass=$(openssl rand -hex 8)
                local in_pass
                read -r -p "密码 [回车默认随机 ${pass}]: " in_pass
                pass=${in_pass:-${pass}}
            else
                pass=""
                warn "SOCKS5 未启用鉴权, 任何人知道 IP 和端口都能使用, 请配合防火墙限制来源"
            fi
            ask_node_route
            node_json=$(jq -nc --arg id "${id}" --arg name "${NODE_NAME}" --argjson port "${PORT}" \
                --arg user "${user}" --arg pass "${pass}" --argjson route "${ROUTE_JSON}" \
                '{id:$id, name:$name, type:"socks", port:$port, username:$user,
                  password:$pass, route:$route}')
            ;;
        *) die "无效选项" ;;
    esac

    store_update --argjson n "${node_json}" '.nodes += [$n]'
    apply_changes
    ok "节点已新增"
    show_node "$(jq -r --arg id "${id}" '.nodes[] | select(.id == $id)' "${STORE_FILE}")"
}

# ====== 修改 / 删除节点 ======
modify_node_params() {
    select_node "选择要修改的节点" || return 0
    local idx="${SELECTED_NODE_INDEX}" n type id
    n=$(node_json_by_index "${idx}")
    type=$(jq -r '.type' <<< "${n}")
    id=$(jq -r '.id' <<< "${n}")

    echo
    printf "${CYAN}修改哪一项?${PLAIN}\n"
    printf "  ${GREEN}1${PLAIN}) 备注名\n"
    printf "  ${GREEN}2${PLAIN}) 监听端口\n"
    case "${type}" in
        vless-reality) printf "  ${GREEN}3${PLAIN}) UUID\n  ${GREEN}4${PLAIN}) Reality 借用 SNI\n  ${GREEN}5${PLAIN}) 重置全部凭据 (UUID + 密钥对 + ShortID, 分享链接泄露时用)\n" ;;
        anytls)        printf "  ${GREEN}3${PLAIN}) 连接密码\n  ${GREEN}4${PLAIN}) 绑定域名\n" ;;
        shadowsocks)   printf "  ${GREEN}3${PLAIN}) 密码\n" ;;
        socks)         printf "  ${GREEN}3${PLAIN}) 用户名 / 密码\n" ;;
    esac
    local c
    read -r -p "选择: " c

    case "${c}" in
        1)
            local in_name
            read -r -p "新的备注名: " in_name
            [[ -n "${in_name}" ]] || die "备注名不能为空"
            store_update --arg id "${id}" --arg v "${in_name}" \
                '(.nodes[] | select(.id == $id) | .name) = $v'
            ;;
        2)
            PORT=""
            ask_port "新的监听端口" "$(jq -r '.port' <<< "${n}")" "${id}"
            store_update --arg id "${id}" --argjson v "${PORT}" \
                '(.nodes[] | select(.id == $id) | .port) = $v'
            ;;
        3)
            case "${type}" in
                vless-reality)
                    local uuid
                    uuid=$("${BIN_PATH}" generate uuid)
                    local in_uuid
                    read -r -p "新的 UUID [回车默认随机 ${uuid}]: " in_uuid
                    uuid=${in_uuid:-${uuid}}
                    store_update --arg id "${id}" --arg v "${uuid}" \
                        '(.nodes[] | select(.id == $id) | .uuid) = $v'
                    ;;
                anytls|shadowsocks)
                    local pass
                    read -r -p "新的密码: " pass
                    [[ -n "${pass}" ]] || die "密码不能为空"
                    store_update --arg id "${id}" --arg v "${pass}" \
                        '(.nodes[] | select(.id == $id) | .password) = $v'
                    ;;
                socks)
                    local user pass
                    read -r -p "新的用户名 (留空 - 表示不鉴权): " user
                    [[ "${user}" == "-" ]] && user=""
                    pass=""
                    [[ -n "${user}" ]] && read -r -p "新的密码: " pass
                    store_update --arg id "${id}" --arg u "${user}" --arg p "${pass}" \
                        '(.nodes[] | select(.id == $id)) |= (.username = $u | .password = $p)'
                    ;;
            esac
            ;;
        4)
            case "${type}" in
                vless-reality)
                    SNI=""
                    printf "${CYAN}当前 SNI: ${YELLOW}%s${PLAIN}\n" "$(jq -r '.sni' <<< "${n}")"
                    ask_sni_choice
                    store_update --arg id "${id}" --arg v "${SNI}" \
                        '(.nodes[] | select(.id == $id) | .sni) = $v'
                    ;;
                anytls)
                    local domain
                    read -r -p "新的域名: " domain
                    domain="${domain//[[:space:]]/}"
                    [[ -n "${domain}" ]] || die "域名不能为空"
                    validate_domain_dns "${domain}" "$(server_ip)"
                    store_update --arg id "${id}" --arg v "${domain}" \
                        '(.nodes[] | select(.id == $id) | .domain) = $v'
                    ;;
                *) die "无效选项" ;;
            esac
            ;;
        5)
            [[ "${type}" == "vless-reality" ]] || die "无效选项"
            # 只换 UUID 能挡住别人使用, 但对方手里的 pbk + sid 仍能通过 Reality 认证、
            # 确认这是代理节点; 链接泄露时三样要一起换
            warn "重置后旧的分享链接 / 二维码全部失效, 所有客户端 (以及把本节点当上游的中转机) 都要换用新链接"
            local yn
            read -r -p "确定重置该节点的 UUID / 密钥对 / ShortID? [y/N]: " yn
            [[ "${yn,,}" == "y" ]] || { warn "已取消"; return 0; }
            local new_uuid new_sid
            new_uuid=$("${BIN_PATH}" generate uuid)
            new_sid=$(random_short_id)
            gen_reality_keypair
            store_update --arg id "${id}" --arg uuid "${new_uuid}" --arg sid "${new_sid}" \
                --arg priv "${REALITY_PRIV}" --arg pub "${REALITY_PUB}" \
                '(.nodes[] | select(.id == $id)) |= (.uuid = $uuid | .short_id = $sid
                                                     | .private_key = $priv | .public_key = $pub)'
            ;;
        *) die "无效选项" ;;
    esac

    apply_changes
    ok "节点已更新"
    show_node "$(jq -r --arg id "${id}" '.nodes[] | select(.id == $id)' "${STORE_FILE}")"
}

modify_node_route() {
    select_node "选择要修改出站策略的节点" || return 0
    local idx="${SELECTED_NODE_INDEX}" n id
    n=$(node_json_by_index "${idx}")
    id=$(jq -r '.id' <<< "${n}")
    ROUTE_JSON=""
    ask_node_route "$(node_route_label "${n}")"
    store_update --arg id "${id}" --argjson r "${ROUTE_JSON}" \
        '(.nodes[] | select(.id == $id) | .route) = $r'
    apply_changes
    ok "出站策略已更新"
    show_node "$(jq -r --arg id "${id}" '.nodes[] | select(.id == $id)' "${STORE_FILE}")"
}

delete_node() {
    select_node "选择要删除的节点" || return 0
    local idx="${SELECTED_NODE_INDEX}" n id name
    n=$(node_json_by_index "${idx}")
    id=$(jq -r '.id' <<< "${n}")
    name=$(jq -r '.name' <<< "${n}")
    local c
    read -r -p "$(printf "${YELLOW}确定删除节点 [%s]? [y/N]: ${PLAIN}" "${name}")" c
    [[ "${c,,}" == "y" ]] || { warn "已取消"; return 0; }
    store_update --arg id "${id}" '.nodes |= map(select(.id != $id))'
    rm -f "${LINKS_DIR}/${id}.txt" "${LINKS_DIR}/${id}.client.json"
    apply_changes
    ok "节点 [${name}] 已删除"
}

# ====== 上游出口管理 ======
manage_upstreams() {
    require_store
    echo
    print_upstreams_table
    echo
    printf "${CYAN}上游出口管理:${PLAIN}\n"
    printf "  ${GREEN}1${PLAIN}) 新增出口\n"
    printf "  ${GREEN}2${PLAIN}) 删除出口\n"
    printf "  ${GREEN}0${PLAIN}) 返回\n"
    local c
    read -r -p "选择 [0-2]: " c
    case "${c}" in
        1)
            create_upstream >/dev/null
            ;;
        2)
            local count
            count=$(upstream_count)
            (( count == 0 )) && { warn "没有可删除的出口"; return 0; }
            local i
            read -r -p "删除第几个 [1-${count}]: " i
            [[ "${i}" =~ ^[0-9]+$ ]] && (( i >= 1 && i <= count )) || { warn "无效选项"; return 0; }
            local tag used
            tag=$(jq -r --argjson i "$((i - 1))" '.upstreams[$i].tag' "${STORE_FILE}")
            used=$(jq -r --arg t "${tag}" \
                '[ .nodes[] | select((.route.outbound? == $t) or (any(.route.rules[]?; .outbound == $t))) | .name ] | join(", ")' \
                "${STORE_FILE}")
            if [[ -n "${used}" ]]; then
                err "该出口仍被以下节点使用: ${used}"
                warn "请先把这些节点的出站策略改到别处, 再删除该出口"
                return 0
            fi
            store_update --arg t "${tag}" '.upstreams |= map(select(.tag != $t))'
            ok "出口已删除"
            apply_changes
            ;;
        *) return 0 ;;
    esac
}

# ====== 安装 / 卸载 ======
do_install() {
    require_root
    detect_os
    detect_arch
    install_deps

    mkdir -p "${WORK_DIR}" "${LINKS_DIR}"
    ensure_singbox
    # 先落地 systemd 单元, 后面新增节点时的自动重启才有服务可重启
    write_service
    systemctl enable "${SERVICE_NAME}" >/dev/null 2>&1 || true

    store_init

    if (( $(node_count) == 0 )); then
        log "创建第一个节点"
        add_node
    else
        print_nodes_table
        local c
        read -r -p "已有节点, 是否新增一个? [y/N]: " c
        if [[ "${c,,}" == "y" ]]; then
            add_node
        else
            apply_changes
        fi
    fi

    restart_and_verify
    ok "安装完成"
}

do_uninstall() {
    require_root
    local c
    read -r -p "$(printf "${YELLOW}确定卸载 sing-box 及全部节点配置? [y/N]: ${PLAIN}")" c
    [[ "${c,,}" == "y" ]] || { warn "已取消"; return 0; }
    systemctl stop "${SERVICE_NAME}" 2>/dev/null || true
    systemctl disable "${SERVICE_NAME}" 2>/dev/null || true
    rm -f "${SERVICE_FILE}" "${BIN_PATH}" "${LOG_FILE}"
    rm -rf "${WORK_DIR}"
    systemctl daemon-reload
    ok "已卸载"
}

do_status() {
    require_root
    [[ -x "${BIN_PATH}" ]] || { warn "未安装"; return 0; }
    systemctl status "${SERVICE_NAME}" --no-pager || true
}

do_restart() {
    require_root
    require_store
    restart_and_verify
}

do_log() {
    require_root
    journalctl -u "${SERVICE_NAME}" -n 100 --no-pager
}

do_rebuild() {
    require_root
    require_store
    ensure_singbox
    write_service
    apply_changes
    ok "配置已按当前节点重新生成"
}

do_update_singbox() {
    require_root
    detect_arch
    local cur new
    cur=$(installed_version || true)
    new=$(get_latest_version)
    log "当前版本: ${cur:-未安装}  最新稳定版: ${new}"
    if [[ "${cur}" == "${new}" ]]; then
        ok "已是最新稳定版"; return 0
    fi
    download_singbox "${new}"
    [[ -f "${STORE_FILE}" ]] && restart_and_verify
    ok "更新完成"
}

do_update_script() {
    log "正在从 GitHub 获取最新脚本..."
    local tmp_file
    tmp_file=$(mktemp)
    if curl -fsSL --connect-timeout 10 -o "${tmp_file}" "${SCRIPT_URL}"; then
        if bash -n "${tmp_file}" 2>/dev/null; then
            local current_path
            current_path=$(readlink -f "$0")
            mv "${tmp_file}" "${current_path}"
            chmod +x "${current_path}"
            ok "脚本更新成功！请重新运行脚本。"
            exit 0
        fi
        err "下载的脚本语法校验失败，可能文件损坏或未下载完整"
    else
        err "下载脚本失败，请检查网络连接"
    fi
    rm -f "${tmp_file}"
}

show_routing_rules() {
    require_store
    echo
    printf "${GREEN}════════════════ 当前分流总览 ════════════════${PLAIN}\n"
    local count i n mode
    count=$(node_count)
    (( count == 0 )) && { warn "当前没有任何节点"; return 0; }
    for (( i = 0; i < count; i++ )); do
        n=$(node_json_by_index "${i}")
        mode=$(jq -r '.route.mode' <<< "${n}")
        printf "\n  ${BLUE}%s${PLAIN} (%s, 端口 %s)\n" \
            "$(jq -r '.name' <<< "${n}")" \
            "$(node_type_label "$(jq -r '.type' <<< "${n}")")" \
            "$(jq -r '.port' <<< "${n}")"
        case "${mode}" in
            direct)
                printf "    所有流量 => ${GREEN}本机直连${PLAIN}\n"
                ;;
            upstream)
                printf "    所有流量 => ${GREEN}%s${PLAIN}\n" "$(upstream_label "$(jq -r '.route.outbound' <<< "${n}")")"
                ;;
            split)
                local rs out
                while read -r rs out; do
                    [[ -z "${rs}" ]] && continue
                    printf "    "; pad_to "$(ruleset_label "${rs}")" 42
                    printf " => ${GREEN}%s${PLAIN}\n" "$(upstream_label "${out}")"
                done < <(jq -r '.route.rules[] | "\(.ruleset) \(.outbound)"' <<< "${n}")
                printf "    "; pad_to "其余流量" 42
                printf " => ${GREEN}本机直连${PLAIN}\n"
                ;;
        esac
    done
    echo
    printf "  ${YELLOW}广告拦截规则集对所有节点生效; 经代理访问本机 / 内网地址、25 端口和 BT 一律拒绝。${PLAIN}\n"
    printf "${GREEN}══════════════════════════════════════════════${PLAIN}\n"
}

# ====== BBR + fq 加速 ======
# 只用内核自带的 tcp_bbr + sch_fq, 不替换内核、不改其它 TCP 参数。
# 文件名排在 Ubuntu 自带的 10-bufferbloat.conf (fq_codel) 和 99-sysctl.conf 之后, 避免被覆盖
BBR_SYSCTL_FILE="/etc/sysctl.d/99-zz-bbr.conf"
BBR_MODULES_FILE="/etc/modules-load.d/bbr.conf"

bbr_enabled() {
    [[ "$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)" == "bbr" \
       && "$(sysctl -n net.core.default_qdisc 2>/dev/null)" == "fq" ]]
}

# 默认路由所在网卡的实际队列, 如 "enp0s6: mq (子队列 fq)"
bbr_nic_qdisc() {
    command -v tc >/dev/null 2>&1 || return 0
    local dev root child
    dev=$(ip route show default 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i+1); exit}}')
    [[ -n "${dev}" ]] || return 0
    root=$(tc qdisc show dev "${dev}" 2>/dev/null | awk '/ root/ {print $2; exit}')
    child=$(tc qdisc show dev "${dev}" 2>/dev/null | awk '/ parent / {print $2}' | sort -u | paste -sd, - || true)
    printf '%s: %s%s' "${dev}" "${root:-?}" "${child:+ (子队列 ${child})}"
}

bbr_print_status() {
    printf "  拥塞控制 : %s  (可用: %s)\n" \
        "$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo '?')" \
        "$(sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null || echo '?')"
    printf "  默认队列 : %s\n" "$(sysctl -n net.core.default_qdisc 2>/dev/null || echo '?')"
    local nic
    nic=$(bbr_nic_qdisc)
    [[ -n "${nic}" ]] && printf "  网卡队列 : %s\n" "${nic}"
    return 0
}

# 共享内核的容器改不了拥塞控制; BBR 需要 4.9+ 内核
bbr_check_env() {
    local virt kver
    virt=$(systemd-detect-virt --container 2>/dev/null || true)
    if [[ -n "${virt}" && "${virt}" != "none" ]]; then
        die "检测到容器环境 (${virt}), 与宿主机共用内核, 无法自行开启 BBR"
    fi
    kver=$(uname -r)
    version_ge "${kver}" "4.9" || die "内核 ${kver} 低于 4.9, 不支持 BBR (本脚本不替换内核)"
}

# 其它会在开机时覆盖本设置的 sysctl 文件 (/etc/sysctl.d 里排在本文件之前的会被本文件覆盖, 不算)
bbr_conflicts() {
    local f
    for f in /etc/sysctl.conf /etc/sysctl.d/*.conf; do
        [[ -f "${f}" && "${f}" != "${BBR_SYSCTL_FILE}" ]] || continue
        if [[ "${f}" == /etc/sysctl.d/* && "${f##*/}" < "${BBR_SYSCTL_FILE##*/}" ]]; then
            continue
        fi
        if grep -qE '^[[:space:]]*net\.(core\.default_qdisc|ipv4\.tcp_congestion_control)[[:space:]]*=' "${f}"; then
            printf '%s\n' "${f}"
        fi
    done
}

# default_qdisc 只对新建的队列生效: 把仍是系统默认队列的网卡重建一次, 免重启立即生效。
# 只动 mq / fq_codel / pfifo_fast / fq, 不碰用户自己配置的限速等队列
bbr_reapply_qdisc() {
    command -v tc >/dev/null 2>&1 || return 0
    local path dev root
    for path in /sys/class/net/*; do
        dev="${path##*/}"
        [[ "${dev}" == "lo" ]] && continue
        root=$(tc qdisc show dev "${dev}" 2>/dev/null | awk '/ root/ {print $2; exit}')
        case "${root}" in
            mq|fq_codel|pfifo_fast|fq) tc qdisc del dev "${dev}" root 2>/dev/null || true ;;
        esac
    done
}

bbr_enable() {
    bbr_check_env
    if ! sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null | grep -qw bbr; then
        modprobe tcp_bbr 2>/dev/null || true
    fi
    sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null | grep -qw bbr \
        || die "内核没有 tcp_bbr 模块 (未编译或被裁剪), 本脚本不替换内核"
    modprobe sch_fq 2>/dev/null || true

    printf 'tcp_bbr\n' > "${BBR_MODULES_FILE}"
    cat > "${BBR_SYSCTL_FILE}" <<'EOF'
# 由 node.sh 写入: BBR 拥塞控制 + fq 队列 (关闭: bash node.sh bbr off)
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF
    sysctl -p "${BBR_SYSCTL_FILE}" >/dev/null || die "应用 ${BBR_SYSCTL_FILE} 失败"
    bbr_reapply_qdisc

    if bbr_enabled; then
        ok "BBR + fq 已开启 (新建的 TCP 连接生效, 已有连接保持原算法)"
    else
        warn "设置已写入, 但当前生效值不是 bbr + fq, 请检查下方状态"
    fi
    local conflicts
    conflicts=$(bbr_conflicts)
    if [[ -n "${conflicts}" ]]; then
        warn "以下文件也设置了拥塞控制 / 队列, 重启后可能覆盖本设置, 建议删掉其中相关行:"
        sed 's/^/    /' <<< "${conflicts}"
    fi
}

bbr_disable() {
    rm -f "${BBR_SYSCTL_FILE}" "${BBR_MODULES_FILE}"
    # 恢复为常见发行版默认值 (systemd / Ubuntu 默认即 fq_codel)
    sysctl -w net.ipv4.tcp_congestion_control=cubic >/dev/null || true
    sysctl -w net.core.default_qdisc=fq_codel >/dev/null || true
    bbr_reapply_qdisc
    ok "已关闭 BBR, 恢复为 cubic + fq_codel"
}

do_bbr() {
    require_root
    case "${1:-}" in
        on)     bbr_enable;  bbr_print_status; return 0 ;;
        off)    bbr_disable; bbr_print_status; return 0 ;;
        status) bbr_print_status; return 0 ;;
    esac
    echo
    printf "${CYAN}BBR + fq 加速${PLAIN} (内核 %s, 仅使用内核自带模块, 不换内核)\n" "$(uname -r)"
    bbr_print_status
    if bbr_enabled; then
        ok "当前已开启"
    fi
    echo
    printf "  ${GREEN}1${PLAIN}) 开启 BBR + fq\n"
    printf "  ${GREEN}2${PLAIN}) 关闭 (恢复 cubic + fq_codel)\n"
    printf "  ${GREEN}0${PLAIN}) 返回\n"
    local c
    read -r -p "选择 [0-2]: " c
    case "${c}" in
        1) bbr_enable;  echo; bbr_print_status ;;
        2) bbr_disable; echo; bbr_print_status ;;
        *) return 0 ;;
    esac
}

# ====== 主菜单 ======
menu() {
    clear
    cat <<EOF
$(printf "${GREEN}")╔══════════════════════════════════════════════╗
║        sing-box 多节点一键管理脚本           ║
║   Reality · AnyTLS · Shadowsocks · SOCKS5    ║
║   多节点并存 · 每节点独立出站 (直连/中转/分流) ║
╚══════════════════════════════════════════════╝$(printf "${PLAIN}")
EOF
    [[ -f "${STORE_FILE}" ]] && print_nodes_table
    cat <<EOF

  1) 安装 / 初始化
  2) 新增节点
  3) 查看节点信息 / 分享链接 / 二维码
  4) 修改节点参数 (端口 / 密码 / UUID / SNI / 域名)
  5) 修改节点出站 (直连 / 中转 / 分流)
  6) 删除节点
  7) 上游出口管理 (中转目的地)
  8) 查看分流总览
  9) 重启服务
 10) 查看运行状态
 11) 查看日志
 12) 重新生成配置并重启
 13) 升级 sing-box
 14) 更新管理脚本
 15) BBR + fq 加速
 16) 卸载
  0) 退出

EOF
    local choice
    read -r -p "请选择 [0-16]: " choice
    case "${choice}" in
        1) do_install ;;
        2) require_store; add_node ;;
        3) show_all_nodes ;;
        4) modify_node_params ;;
        5) modify_node_route ;;
        6) delete_node ;;
        7) manage_upstreams ;;
        8) show_routing_rules ;;
        9) do_restart ;;
        10) do_status ;;
        11) do_log ;;
        12) do_rebuild ;;
        13) do_update_singbox ;;
        14) do_update_script ;;
        15) do_bbr ;;
        16) do_uninstall ;;
        0) exit 0 ;;
        *) warn "无效选项" ;;
    esac
    echo; press_enter; menu
}

# ====== 入口 ======
main() {
    case "${1:-}" in
        install)        do_install ;;
        add)            require_root; require_store; add_node ;;
        list|ls)        print_nodes_table ;;
        show|info)      show_all_nodes ;;
        del|delete)     require_root; delete_node ;;
        outbound|route) require_root; modify_node_route ;;
        upstream)       require_root; manage_upstreams ;;
        rules)          show_routing_rules ;;
        rebuild)        do_rebuild ;;
        uninstall)      do_uninstall ;;
        status)         do_status ;;
        restart)        do_restart ;;
        log|logs)       do_log ;;
        update)         do_update_singbox ;;
        update-script)  do_update_script ;;
        bbr)            do_bbr "${2:-}" ;;
        ""|menu)        menu ;;
        *) cat <<EOF
用法: bash $0 [子命令]
  install       安装 / 初始化
  add           新增一个节点
  list          节点列表
  show          显示所有节点信息 / 分享链接
  del           删除节点
  outbound      修改某个节点的出站策略 (直连 / 中转 / 分流)
  upstream      上游出口管理 (中转目的地)
  rules         查看分流总览
  rebuild       按当前节点重新生成配置并重启
  restart       重启服务
  status        查看服务状态
  log           查看日志
  update        升级 sing-box 到最新稳定版
  update-script 更新本管理脚本
  bbr [on|off|status]  BBR + fq 加速 (不带参数进入交互)
  uninstall     卸载
  (无参数)      进入交互菜单
EOF
        ;;
    esac
}

main "$@"
