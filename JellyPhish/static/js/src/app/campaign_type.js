/*
    campaign_type.js
    Progressive-enhancement add-on for the New Campaign modal: adds the campaign
    "type" selector (Landing Page vs AiTM Proxy / Evilginx) and adapts the form.
    It overrides the global launch() so an AiTM campaign is sent without a landing
    page (its URL is the Evilginx lure). No compiled bundle change required.

    Hand-written; served directly from /js/src/app/campaign_type.js.
*/
(function () {
    "use strict";

    function currentType() {
        var el = document.getElementById("campaign_type");
        return el ? el.value : "landing_page";
    }

    // Show/hide fields based on the selected campaign type.
    function applyType() {
        var aitm = currentType() === "aitm";
        var landingRow = document.getElementById("landingPageRow");
        var aitmBlock = document.getElementById("aitmBlock");
        var urlLabel = document.getElementById("urlLabel");
        if (landingRow) landingRow.style.display = aitm ? "none" : "";
        if (aitmBlock) aitmBlock.style.display = aitm ? "" : "none";
        if (urlLabel) {
            urlLabel.childNodes[0].nodeValue = aitm ? "Lure URL (Evilginx): " : "URL: ";
        }
        var urlInput = document.getElementById("url");
        if (urlInput) {
            urlInput.placeholder = aitm ? "https://login.your-phish-domain.com/lure-path" : "http://192.168.1.1";
        }
    }

    // wireAbout makes an "About" button toggle an inline help panel (hidden by
    // default), with a hover tooltip. No-op if the elements aren't present.
    function wireAbout(btnId, panelId) {
        var btn = document.getElementById(btnId);
        if (!btn) {
            return;
        }
        if (window.jQuery) {
            jQuery(btn).tooltip();
        }
        btn.addEventListener("click", function () {
            var panel = document.getElementById(panelId);
            if (panel) {
                panel.style.display = panel.style.display === "none" ? "" : "none";
            }
        });
    }

    function install() {
        var sel = document.getElementById("campaign_type");
        if (sel) {
            sel.addEventListener("change", applyType);
            applyType();
        }

        // "How to set up" — hover shows a tooltip, click expands the runbook.
        var helpBtn = document.getElementById("aitmHelpBtn");
        if (helpBtn) {
            if (window.jQuery) {
                jQuery(helpBtn).tooltip();
            }
            helpBtn.addEventListener("click", function () {
                var help = document.getElementById("aitmHelp");
                if (help) {
                    help.style.display = help.style.display === "none" ? "" : "none";
                }
            });
        }

        // "About" expanders for the landing-delivery toggles.
        wireAbout("browserCheckAboutBtn", "browserCheckAbout");
        wireAbout("obfuscateAboutBtn", "obfuscateAbout");

        // Override launch() with a type-aware version. The original reads the
        // landing-page select synchronously, which has no value for AiTM.
        if (typeof window.launch === "function" && typeof Swal !== "undefined") {
            window.launch = launchTyped;
        }
    }

    function launchTyped() {
        Swal.fire({
            title: "Are you sure?",
            text: "This will schedule the campaign to be launched.",
            type: "question",
            animation: false,
            showCancelButton: true,
            confirmButtonText: "Launch",
            confirmButtonColor: "#7d1d1d",
            reverseButtons: true,
            allowOutsideClick: false,
            showLoaderOnConfirm: true,
            preConfirm: function () {
                return new Promise(function (resolve) {
                    var groups = [];
                    $("#users").select2("data").forEach(function (g) { groups.push({ name: g.text }); });

                    var sendBy = $("#send_by_date").val();
                    if (sendBy !== "") {
                        sendBy = moment(sendBy, "MMMM Do YYYY, h:mm a").utc().format();
                    }
                    var type = currentType();
                    var campaign = {
                        name: $("#name").val(),
                        type: type,
                        template: { name: pick("#template") },
                        url: $("#url").val(),
                        smtp: { name: pick("#profile") },
                        launch_date: moment($("#launch_date").val(), "MMMM Do YYYY, h:mm a").utc().format(),
                        send_by_date: sendBy || null,
                        disable_tracking: !$("#track_opens_checkbox").prop("checked"),
                        groups: groups
                    };
                    if (type === "aitm") {
                        campaign.encryption_key = ($("#encryption_key").val() || "").trim();
                        // No landing page for an AiTM campaign, so no obfuscation.
                    } else {
                        campaign.page = { name: pick("#page") };
                        campaign.obfuscate_page = $("#obfuscate_page_checkbox").prop("checked");
                        campaign.browser_check = $("#browser_check_checkbox").prop("checked");
                    }

                    api.campaigns.post(campaign).success(function (c) {
                        window._launchedCampaign = c;
                        resolve();
                    }).error(function (e) {
                        $("#modal\\.flashes").empty().append(
                            '<div style="text-align:center" class="alert alert-danger"><i class="fa fa-exclamation-circle"></i> ' +
                            e.responseJSON.message + "</div>");
                        Swal.close();
                    });
                });
            }
        }).then(function (result) {
            if (result.value) {
                Swal.fire("Campaign Scheduled!", "This campaign has been scheduled for launch!", "success");
            }
            $('button:contains("OK")').on("click", function () {
                if (window._launchedCampaign) {
                    window.location = "/campaigns/" + window._launchedCampaign.id.toString();
                }
            });
        });
    }

    // Read the selected text of a select2 field, tolerating an empty selection.
    function pick(id) {
        var data = $(id).select2("data");
        return data && data[0] ? data[0].text : "";
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", install);
    } else {
        install();
    }
})();
