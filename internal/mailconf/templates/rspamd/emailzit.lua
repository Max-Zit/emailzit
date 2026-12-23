-- EmailZit: written by the root helper; changes are overwritten.
--
-- A signed-in mail user may only put a From address in the header that
-- its login may also use as the envelope sender. Postfix checks the
-- envelope (reject_sender_login_mismatch); the header is only visible to
-- a milter, so it is checked here.
--
-- Without this, ana@example.com could write "From: ceo@example.com" and
-- the message would go out with the domain's own DKIM signature - a
-- colleague forging a colleague, which passes every check at the
-- receiver. (Another CUSTOMER's domain is already impossible: rspamd does
-- not sign when the From domain and the envelope sender differ, and
-- Postfix refuses an empty envelope sender on the submission ports.)
--
-- The question is asked live at the EmailZit server, so a mailbox or a
-- send-as alias made a minute ago already works. ANY other outcome allows
-- the message: a login that is not a mailbox of this server (mail from
-- websites names the hosting account with XCLIENT, the HostZit relay
-- signs in with a login of its own), no answer, a broken answer, a
-- message without a usable From - a mail server that cannot ask must not
-- stop mail.
--
-- The request is made with a CALLBACK and not in the synchronous form: in
-- a prefilter the synchronous call never comes back. That was tried in the
-- lab on 2026-12-22 - the callback stopped at exactly that line and the
-- forged message went through unchecked - which is why this is written the
-- long way round.

local rspamd_http = require "rspamd_http"
local rspamd_logger = require "rspamd_logger"
local ucl = require "ucl"

local sender_url = "http://{{.SenderCheck}}{{.SenderPath}}"
local sender_token = "Bearer {{.AuthPolicyToken}}"

rspamd_config:register_symbol({
  name = "EMAILZIT_FROM_NOT_OWN",
  type = "prefilter",
  priority = 10,
  callback = function(task)
    local user = task:get_user()
    if not user then
      return
    end
    -- EVERY address of the header, not just the first: "From: ana@x,
    -- sef@x" is exactly the forgery this rule is for, and reading only
    -- from[1] let it through (0.16.0).
    local from = task:get_from("mime")
    if not from then
      return
    end
    local addrs, shown = {}, nil
    for _, a in ipairs(from) do
      if a["addr"] and a["addr"] ~= "" then
        addrs[#addrs + 1] = string.format("%q", a["addr"])
        shown = shown or a["addr"]
      end
    end
    if #addrs == 0 then
      return
    end
    local addr = shown
    local list = "[" .. table.concat(addrs, ",") .. "]"
    local function answered(err, code, body)
      if err or code ~= 200 or not body then
        rspamd_logger.infox(task, "sender check not answered: %s", err or code)
        return
      end
      local parser = ucl.parser()
      local ok, perr = parser:parse_string(body)
      if not ok then
        rspamd_logger.infox(task, "sender check answer not read: %s", perr)
        return
      end
      local answer = parser:get_object()
      if answer and answer.known and not answer.allowed then
        -- The refusal itself is the result; a prefilter has no score to
        -- insert, and insert_result would only log "unknown symbol".
        rspamd_logger.infox(task, "From %s is not an address %s may use: refused", addr, user)
        task:set_pre_result("reject",
          "You may only send with your own address in the From header. Ask your provider for a send-as alias.",
          "emailzit")
      end
    end
    rspamd_http.request({
      task = task,
      url = sender_url,
      headers = { Authorization = sender_token, ["Content-Type"] = "application/json" },
      body = string.format('{"login":%s,"from":%s}', string.format("%q", user), list),
      timeout = 5,
      method = "POST",
      callback = answered,
    })
  end,
})
