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
-- the message: an unknown login (mail from websites names the hosting
-- account with XCLIENT, the HostZit relay signs in with a login of its
-- own), no answer, a broken answer, a message without a usable From - a
-- mail server that cannot ask must not stop mail.

local rspamd_http = require "rspamd_http"
local rspamd_logger = require "rspamd_logger"

local sender_url = "http://{{.SenderCheck}}{{.SenderPath}}"
local sender_token = "Bearer {{.AuthPolicyToken}}"

rspamd_config:register_symbol({
  name = "EMAILZIT_FROM_NOT_OWN",
  type = "prefilter",
  priority = 10,
  callback = function(task)
    if not task:get_user() then
      return
    end
    local from = task:get_from("mime")
    if not from or not from[1] or not from[1]["addr"] or from[1]["addr"] == "" then
      return
    end
    local body = string.format('{"login":%s,"from":%s}',
      string.format("%q", task:get_user()), string.format("%q", from[1]["addr"]))
    local err, response = rspamd_http.request({
      task = task,
      url = sender_url,
      headers = { Authorization = sender_token, ["Content-Type"] = "application/json" },
      body = body,
      timeout = 5,
      method = "POST",
    })
    if err or not response or response.code ~= 200 or not response.content then
      rspamd_logger.infox(task, "sender check not answered: %s", err or "no answer")
      return
    end
    local parser = require("ucl").parser()
    local ok, perr = parser:parse_string(response.content)
    if not ok then
      rspamd_logger.infox(task, "sender check answer not read: %s", perr)
      return
    end
    local answer = parser:get_object()
    if answer and answer.known and not answer.allowed then
      task:insert_result("EMAILZIT_FROM_NOT_OWN", 1.0, from[1]["addr"])
      task:set_pre_result("reject",
        "You may only send with your own address in the From header. Ask your provider for a send-as alias.",
        "emailzit")
    end
  end,
})
