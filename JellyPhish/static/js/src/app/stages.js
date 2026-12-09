/*
    stages.js
    Progressive-enhancement add-on for the Landing Pages editor: adds multi-stage
    scenario editing without modifying the compiled bundle. It wraps the global
    edit/copy/dismiss functions and the api.pages.post / api.pageId.put calls
    (all exposed globally by the un-wrapped app build) to load and persist the
    page's `stages` array. A page with no extra stages behaves exactly as before.

    Hand-written and served directly (no build step required).
*/
(function () {
    "use strict";

    // extraStages holds stages 1..N. Stage 0 is the page's own HTML and the
    // capture/activity checkboxes already in the modal.
    var extraStages = [];

    function esc(s) {
        return String(s == null ? "" : s).replace(/[&<>"]/g, function (c) {
            return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c];
        });
    }

    function slugLabel(slug) {
        return slug ? "/" + esc(slug) : '<em class="text-muted">(no slug)</em>';
    }

    function render() {
        var list = document.getElementById("stagesList");
        var empty = document.getElementById("stagesEmpty");
        if (!list) {
            return;
        }
        list.innerHTML = "";
        if (extraStages.length === 0) {
            if (empty) {
                empty.style.display = "";
            }
            return;
        }
        if (empty) {
            empty.style.display = "none";
        }
        extraStages.forEach(function (st, i) {
            var el = document.createElement("div");
            el.className = "well well-sm jp-stage";
            el.innerHTML =
                '<div class="jp-stage-head">' +
                '<strong>Stage ' + (i + 1) + ' <small class="jp-slug-label">' + slugLabel(st.slug) + "</small></strong>" +
                '<span class="jp-stage-ctrls">' +
                '<button type="button" class="btn btn-xs btn-default" data-act="up" ' + (i === 0 ? "disabled" : "") + ' title="Move up"><i class="fa fa-arrow-up"></i></button> ' +
                '<button type="button" class="btn btn-xs btn-default" data-act="down" ' + (i === extraStages.length - 1 ? "disabled" : "") + ' title="Move down"><i class="fa fa-arrow-down"></i></button> ' +
                '<button type="button" class="btn btn-xs btn-danger" data-act="del" title="Remove stage"><i class="fa fa-trash-o"></i></button>' +
                "</span>" +
                "</div>" +
                '<input type="text" class="form-control input-sm jp-slug" placeholder="path slug, e.g. verify" value="' + esc(st.slug) + '" />' +
                '<textarea class="form-control jp-html" rows="6" spellcheck="false" placeholder="Stage HTML">' + esc(st.html) + "</textarea>" +
                '<div class="jp-stage-opts">' +
                '<label><input type="checkbox" class="jp-creds"' + (st.capture_credentials ? " checked" : "") + "> Capture data</label>" +
                '<label><input type="checkbox" class="jp-pw"' + (st.capture_passwords ? " checked" : "") + "> Capture passwords</label>" +
                '<label><input type="checkbox" class="jp-beacon"' + (st.check_user_activity ? " checked" : "") + "> Check activity</label>" +
                "</div>";

            el.querySelector(".jp-slug").addEventListener("input", function () {
                st.slug = this.value;
                el.querySelector(".jp-slug-label").innerHTML = slugLabel(st.slug);
            });
            el.querySelector(".jp-html").addEventListener("input", function () {
                st.html = this.value;
            });
            el.querySelector(".jp-creds").addEventListener("change", function () {
                st.capture_credentials = this.checked;
                if (!this.checked) {
                    st.capture_passwords = false;
                }
                render();
            });
            el.querySelector(".jp-pw").addEventListener("change", function () {
                st.capture_passwords = this.checked;
                if (this.checked) {
                    st.capture_credentials = true;
                }
                render();
            });
            el.querySelector(".jp-beacon").addEventListener("change", function () {
                st.check_user_activity = this.checked;
            });
            el.querySelector('[data-act="up"]').addEventListener("click", function () {
                move(i, -1);
            });
            el.querySelector('[data-act="down"]').addEventListener("click", function () {
                move(i, 1);
            });
            el.querySelector('[data-act="del"]').addEventListener("click", function () {
                extraStages.splice(i, 1);
                render();
            });
            list.appendChild(el);
        });
    }

    function move(i, d) {
        var j = i + d;
        if (j < 0 || j >= extraStages.length) {
            return;
        }
        var tmp = extraStages[i];
        extraStages[i] = extraStages[j];
        extraStages[j] = tmp;
        render();
    }

    function addStage() {
        extraStages.push({
            slug: "",
            html: "<html>\n<body>\n\n</body>\n</html>",
            capture_credentials: false,
            capture_passwords: false,
            check_user_activity: false
        });
        render();
    }

    function loadStages(arr) {
        extraStages = (arr || []).map(function (s) {
            return {
                slug: s.slug || "",
                html: s.html || "",
                capture_credentials: !!s.capture_credentials,
                capture_passwords: !!s.capture_passwords,
                check_user_activity: !!s.check_user_activity
            };
        });
        render();
    }

    // collectStages returns the exact shape the API expects for page.stages,
    // normalizing so capturing passwords implies capturing credentials.
    function collectStages() {
        return extraStages.map(function (s) {
            return {
                slug: s.slug || "",
                html: s.html || "",
                capture_credentials: s.capture_passwords ? true : !!s.capture_credentials,
                capture_passwords: !!s.capture_passwords,
                check_user_activity: !!s.check_user_activity
            };
        });
    }

    function setFreeNav(on) {
        var cb = document.getElementById("free_navigation_checkbox");
        if (cb) {
            cb.checked = !!on;
        }
    }

    function getFreeNav() {
        var cb = document.getElementById("free_navigation_checkbox");
        return !!(cb && cb.checked);
    }

    function install() {
        var addBtn = document.getElementById("addStageBtn");
        if (addBtn) {
            addBtn.addEventListener("click", addStage);
        }

        // Load a page's stages when the editor opens.
        if (typeof window.edit === "function") {
            var origEdit = window.edit;
            window.edit = function (idx) {
                origEdit(idx);
                var page = idx !== -1 && window.pages && window.pages[idx] ? window.pages[idx] : null;
                loadStages(page ? page.stages : []);
                setFreeNav(page ? page.free_navigation : false);
            };
        }
        if (typeof window.copy === "function") {
            var origCopy = window.copy;
            window.copy = function (idx) {
                origCopy(idx);
                var page = window.pages && window.pages[idx] ? window.pages[idx] : null;
                loadStages(page ? page.stages : []);
                setFreeNav(page ? page.free_navigation : false);
            };
        }
        if (typeof window.dismiss === "function") {
            var origDismiss = window.dismiss;
            window.dismiss = function () {
                origDismiss();
                loadStages([]);
                setFreeNav(false);
            };
        }

        // Persist stages on both create and edit.
        if (window.api && api.pages && typeof api.pages.post === "function") {
            var origPost = api.pages.post;
            api.pages.post = function (page) {
                if (page && typeof page === "object") {
                    page.stages = collectStages();
                    page.free_navigation = getFreeNav();
                }
                return origPost.apply(this, arguments);
            };
        }
        if (window.api && api.pageId && typeof api.pageId.put === "function") {
            var origPut = api.pageId.put;
            api.pageId.put = function (page) {
                if (page && typeof page === "object") {
                    page.stages = collectStages();
                    page.free_navigation = getFreeNav();
                }
                return origPut.apply(this, arguments);
            };
        }
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", install);
    } else {
        install();
    }
})();
