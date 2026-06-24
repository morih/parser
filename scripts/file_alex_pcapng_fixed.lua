-- file_alex_pcapng_fixed.lua
-- encoding: utf-8
--
-- ataradov/usb-sniffer が出力する pcapng ファイルを USB Packet Viewer で
-- 読み込むためのファイルハンドラ。元記事(blog.csdn.net/weixin_43764787/article/details/143241323)
-- のコードをベースに、以下を修正:
--
--   1. 固定オフセット200への決め打ちシークを廃止し、Section Header Block /
--      Interface Description Block を正しく辿って最初のEPBの位置を計算する
--   2. EPBの idb_id を確認し、USBパケット用インターフェース(linktype=294,
--      name="usb")以外(syslog/infoチャンネル, linktype=252)のパケットは
--      読み飛ばす
--
-- 検証はあくまで提示されたサンプルダンプ(800バイト程度)に基づくものであり、
-- ファイル全体やUSBLLパケット部分(idb_id=0側)の構造は未検証。
-- 実際に使う前に、idb_id=0のEPBペイロードがUSB Packet Viewerの期待する
-- USBLLパケット形式(DLT_USBLL=288相当のレイアウト)と一致するかは別途確認が必要。

require("file_base")
local unpack              = string.unpack

local PCAPNG_SHB_TYPE     = 0x0A0D0D0A
local PCAPNG_MAGIC        = 0x1A2B3C4D
local BLOCK_TYPE_IDB      = 0x00000001
local BLOCK_TYPE_EPB      = 0x00000006
local LINKTYPE_USB        = 294 -- ataradov usb-sniffer の "usb" インターフェース

local alex_pcapng_handler = {
    name = "alex_pcapng_fixed",
    description = "ataradov usb-sniffer pcapng (syslog channel excluded)",
    -- 拡張子は *.pcapng のまま使う。
    --
    -- file_base.lua の open_file() はハンドラ選定に拡張子を使わず、
    -- 登録順に init_read() を試して最初に true を返したものを使う設計
    -- なので、読み込み専用の用途であれば拡張子を変える必要はない。
    --
    -- 注意: file_base.lua の write_file() は拡張子の有無判定に
    -- string.find(extension, ext) という素のパターンマッチングを使う。
    -- Lua のパターンでは "." が「任意の1文字」を意味するため、
    -- 拡張子 "*.pcapng" は ".pcap" というパターンにもマッチしてしまう。
    -- このため、保存先が ".pcap"(file_pcap.lua向け)であっても、
    -- handlers を後から登録した本ハンドラが string.find でマッチし、
    -- write_file 内の選定ループ(break無し、最後にマッチしたものを使う)
    -- によって誤って選ばれることがある。
    --
    -- 対策として、init_write/write_packet を「標準pcap(nano秒)形式の
    -- 書き込み」として実装しておく。こうすることで、本ハンドラが
    -- 誤って選ばれた場合でも file_pcap.lua と同じ内容を書き出すだけに
    -- なり、保存が0バイトで失敗する事態を防ぐ。
    extension = "*.pcapng",

    PCAP_NANO_MAGIC = 0xa1b23c4d,
    DLT_USBLL = 288,

    init_write = function(self, file)
        local pack = string.pack
        file:write(pack("I4", self.PCAP_NANO_MAGIC))
        file:write("\x02\x00\x04\x00")
        file:write(pack("I4I4I4I4", 0, 0, 65535, self.DLT_USBLL))
        return true
    end,

    write_packet = function(self, file, ts, nano, pkt, status)
        local pack = string.pack
        file:write(pack("I4I4I4I4", ts, nano, #pkt, #pkt), pkt)
        return true
    end,

    init_read = function(self, file)
        local header = file:read(12)
        if not header or #header ~= 12 then return false end

        local shb_type = unpack("I4", header)
        local block_len = unpack("I4", header, 5)
        local magic = unpack("I4", header, 9)

        if shb_type ~= PCAPNG_SHB_TYPE or magic ~= PCAPNG_MAGIC then
            return false
        end

        -- SHBを読み終えた位置まで進む(マジックナンバー決め打ちをやめる)
        file:seek("set", block_len)

        -- 続くIDB群を走査し、"usb"という名前を持つインターフェースの
        -- idb_id(出現順インデックス)と、そのタイムスタンプ分解能
        -- (if_tsresolオプション)を特定する。同時に全IDBを読み飛ばし、
        -- 最初のEPBの直前まで進める。
        --
        -- pcapng仕様上、EPBのTimestamp(High)/Timestamp(Low)は
        -- 「秒+マイクロ秒」のような2分割ではなく、単一の64bit値の
        -- 上位/下位32bitである。この64bit値の単位(分解能)は、対応する
        -- IDBのif_tsresolオプション(code=9)で指定される。
        -- 値が9なら10^-9秒(ナノ秒)、6なら10^-6秒(マイクロ秒)、
        -- オプション自体が無ければ仕様上はマイクロ秒とみなす。
        self.target_idb_id = nil
        self.target_ts_divisor = nil -- raw_ts -> 秒 に変換するための除数
        local idb_index = 0
        while true do
            local pos = file:seek("cur", 0)
            local head = file:read(8)
            if not head or #head < 8 then return false end
            local btype = unpack("I4", head)
            local blen = unpack("I4", head, 5)

            if btype ~= BLOCK_TYPE_IDB then
                -- IDB以外が来たら、そこがパケット列の先頭
                file:seek("set", pos)
                break
            end

            local body = file:read(blen - 8)
            local linktype = unpack("I2", body)

            -- if_tsresolオプション(code=9)を探す。デフォルトはマイクロ秒(10^-6)。
            local tsresol_pow10 = 6
            local opt_off = 1 + 8 -- linktype(2)+reserved(2)+snaplen(4)の後、bodyの先頭からのオフセット
            while opt_off + 4 <= #body do
                local opt_code = unpack("I2", body, opt_off)
                local opt_len = unpack("I2", body, opt_off + 2)
                if opt_code == 0 then break end -- end of options
                if opt_code == 9 and opt_len == 1 then
                    local v = body:byte(opt_off + 4)
                    if v < 0x80 then
                        tsresol_pow10 = v -- MSB=0: 10^-v 秒
                    else
                        -- MSB=1: 2^-(v&0x7f) 秒。今回は10進分解能のみ対応。
                        -- ataradov usb-sniffer は10進分解能を使う前提のため、
                        -- このケースに遭遇した場合は安全側にマイクロ秒を仮定する。
                        tsresol_pow10 = 6
                    end
                end
                local pad = (4 - opt_len % 4) % 4
                opt_off = opt_off + 4 + opt_len + pad
            end

            if linktype == LINKTYPE_USB then
                self.target_idb_id = idb_index
                -- raw_ts(64bit, 10^-tsresol_pow10秒単位) を秒に変換する除数。
                -- 浮動小数点(10^n)ではなく整数のべき乗で保持し、後続の
                -- 整数演算(//, %)が float に化けないようにする。
                local d = 1
                for _ = 1, tsresol_pow10 do d = d * 10 end
                self.target_ts_divisor = d
            end
            idb_index = idb_index + 1
            -- file:read(blen - 8) によって、ファイルポインタは既に
            -- このIDBブロックの末尾(次のブロックの先頭)まで進んでいるため、
            -- ここで追加のseekは不要
        end

        if self.target_idb_id == nil then
            -- "usb"という名前のインターフェースが見つからなければ
            -- 安全側に倒してidb_id=0、マイクロ秒分解能を仮定する
            self.target_idb_id = 0
            self.target_ts_divisor = 1000000 -- マイクロ秒(10^6)、整数のまま
        end

        return true
    end,

    read_packet = function(self, file)
        while true do
            local t = file:read(28)
            if not t then return nil end
            if #t < 28 then return nil end

            local epb_type, block_len, idb_id, ts_hi, ts_lo, act_len, org_len =
                unpack("I4I4I4I4I4I4I4", t)

            if epb_type ~= BLOCK_TYPE_EPB then
                -- 想定外のブロック種別。打ち切る。
                return nil
            end

            local pkt = file:read(act_len)
            if not pkt or #pkt ~= act_len then return nil end

            -- パディング・オプション部分をスキップ(末尾のblock_len重複を含む)
            local remaining = block_len - 28 - act_len
            if remaining > 0 then
                file:seek("cur", remaining)
            end

            if idb_id == self.target_idb_id then
                -- USBインターフェース側のパケットのみ返す。
                --
                -- pcapng仕様上、ts_hi/ts_loは「秒+ナノ秒」のような
                -- 2分割ではなく、単一の64bit値(単位は target_ts_divisor
                -- で決まる、ataradov usb-snifferの場合は通常ナノ秒)の
                -- 上位/下位32bit。file_base.lua が要求する戻り値の形式は
                -- 「ts=エポック秒の整数」「nano=その秒内のナノ秒オフセット」
                -- なので、ここで正しく分解する。
                local raw_ts = (ts_hi << 32) | ts_lo
                local divisor = self.target_ts_divisor or 1000000
                local ts_sec = raw_ts // divisor
                local frac_units = raw_ts % divisor
                -- frac_units(divisor単位の小数部)をナノ秒(10^9単位)に変換。
                -- divisor は整数のべき乗(10^6 や 10^9 など)なので、
                -- ここも整数演算のみで完結させ、float化を避ける。
                local nano = frac_units * (1000000000 // divisor)
                return ts_sec, nano, pkt, 0
            end
            -- idb_idが一致しない(syslog/info側)場合はループを継続し、
            -- 次のEPBを読みに行く(=このパケットは読み飛ばす)
        end
    end
}

register_file_handler(alex_pcapng_handler)

package.loaded["file_alex_pcapng_fixed"] = "file_alex_pcapng_fixed"
