/*
    theme.js
    Themes the Highcharts "chrome" (fonts, background, axes, legend, tooltip) for
    the JellyPhish oxblood/monospace look. Highcharts is configured in JavaScript,
    not CSS, so this runs after the vendor bundle (which defines Highcharts) and
    before the page scripts that draw charts.

    Series/point FILL colors are NOT set here: those carry status meaning (Email
    Sent, Clicked Link, Submitted Data, ...) and are mapped, old hex -> theme hex,
    directly in the dashboard/campaign_results bundles so the meaning is preserved
    and the mapping survives the pages' polling redraws. This file only styles the
    surrounding frame. No bundle rebuild required.
*/
(function () {
    "use strict";
    if (typeof window.Highcharts === "undefined") {
        return;
    }
    var H = window.Highcharts;

    var OXBLOOD = "#7d1d1d",
        INK = "#191919",
        MUTED = "#6d6663",
        LINE = "#d3cdcb",
        MONO = '"JetBrains Mono","Cascadia Mono","DejaVu Sans Mono","Roboto Mono",Menlo,Consolas,monospace';

    // Distinguishable but on-theme: oxblood, rust, grey, green, ink, tan, slate.
    var PALETTE = ["#7d1d1d", "#b0451c", "#6d6663", "#2f7d32", "#191919", "#a9803f", "#4a6d7c"];

    H.setOptions({
        colors: PALETTE,
        chart: {
            style: { fontFamily: MONO },
            backgroundColor: "transparent"
        },
        title: { style: { color: INK, fontFamily: MONO } },
        subtitle: { style: { color: MUTED, fontFamily: MONO } },
        xAxis: {
            lineColor: LINE,
            tickColor: LINE,
            gridLineColor: LINE,
            labels: { style: { color: MUTED, fontFamily: MONO } },
            title: { style: { color: MUTED, fontFamily: MONO } }
        },
        yAxis: {
            gridLineColor: LINE,
            lineColor: LINE,
            tickColor: LINE,
            labels: { style: { color: MUTED, fontFamily: MONO } },
            title: { style: { color: MUTED, fontFamily: MONO } }
        },
        legend: { itemStyle: { color: INK, fontFamily: MONO } },
        tooltip: {
            backgroundColor: INK,
            borderColor: OXBLOOD,
            style: { color: "#ffffff", fontFamily: MONO }
        },
        plotOptions: {
            series: { dataLabels: { style: { fontFamily: MONO, color: INK, textOutline: "none" } } }
        }
    });
})();
