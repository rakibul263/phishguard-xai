/* PhishGuard XAI — User-Friendly Bilingual Dictionary (Default: বাংলা | EN) */

(() => {
  "use strict";

  const DICT = {
    bn: {
      nav_scanner: "লিংক চেক",
      nav_analysis: "প্রজেক্ট বিশ্লেষণ",

      hero_title: "যেকোনো লিংক, SMS বা QR নিরাপদ কি না যাচাই করুন",
      hero_sub:
        "৩টি স্মার্ট AI মডেল দিয়ে মুহূর্তেই জানুন ওয়েবসাইটটি আসল নাকি ফিশিং — সাথে সহজ ভাষায় কারণ দেখুন।",

      mode_url: "লিংক চেক",
      mode_sms: "SMS চেক",
      mode_qr: "QR কোড",

      url_placeholder: "যেকোনো লিংক এখানে পেস্ট করুন (যেমন https://example.com)",
      scan_btn: "যাচাই",
      scanning_btn: "চেক হচ্ছে...",
      scan_options: "সেটিংস",
      fusion_strategy: "বিশ্লেষণ পদ্ধতি",
      fusion_consensus: "স্মার্ট কনসেনসাস (সেরা)",
      fusion_weighted: "অ্যাকুরেসি-ভিত্তিক গড়",
      fusion_average: "সাধারণ সমান গড়",
      live_dns_title: "লাইভ ওয়েবসাইট ও SSL চেক",
      live_dns_sub: "৩ সেকেন্ডে আসল সাইট ও লক যাচাই",

      empty_title: "যেকোনো লিংক, SMS বা QR যাচাই করতে প্রস্তুত",
      empty_sub:
        "ওপরে লিংক পেস্ট করে যাচাই চাপুন — আমাদের ৩টি AI মডেল মিলে নিরাপদ ও ঝুঁকির কারণ সহজভাবে দেখাবে।",

      // SMS Scanner
      sms_placeholder:
        "সন্দেহজনক যেকোনো SMS বা WhatsApp মেসেজ এখানে পেস্ট করুন (যেমন বিকাশ, নগদ, ব্যাংক বা পার্সেল মেসেজ)...",
      sms_sample_btn: "নমুনা ফিশিং SMS দেখুন",
      sms_scan_btn: "SMS লিংক চেক করুন",
      sms_scanning_btn: "চেক হচ্ছে...",
      sms_summary_title: "SMS-এ পাওয়া লিংকগুলোর ফলাফল",
      sms_links_found: "টি লিংক পাওয়া গেছে",
      sms_link_found_one: "টি লিংক পাওয়া গেছে",
      sms_no_links: "এই মেসেজে কোনো ওয়েবসাইট লিংক পাওয়া যায়নি।",
      sms_shortener_tag: "শর্ট লিংক",
      sms_click_hint: "যেকোনো লিংকে ক্লিক করলে নিচে বিস্তারিত কারণ দেখতে পারবেন।",
      sms_sample_text:
        "জরুরি বার্তা: আপনার bKash অ্যাকাউন্ট বন্ধ হয়ে যাচ্ছে! ২ ঘণ্টার মধ্যে যাচাই করুন bkash-verify-kyc.xyz/login?id=88412 অথবা bit.ly/3x99Verify লিংকে। অফিসিয়াল ওয়েবসাইট: https://www.bkash.com",

      // QR Scanner
      qr_upload_title: "QR কোডের ছবি দিন",
      qr_upload_sub: "ফোন বা কম্পিউটার থেকে QR ছবি বাছাই করুন",
      qr_camera_start: "ক্যামেরা চালু করুন",
      qr_camera_stop: "ক্যামেরা বন্ধ করুন",
      qr_camera_hint: "লিংক না খুলেই নিরাপদভাবে QR কোড স্ক্যান করতে ক্যামেরা ধরুন।",
      qr_payload_label: "QR কোডের ভেতরের লেখা (স্বয়ংক্রিয়ভাবে খোলা হয়নি)",
      qr_no_url_note: "এই QR কোডে কোনো ওয়েবসাইট লিংক নেই।",
      qr_not_found: "ছবিটিতে কোনো QR কোড পাওয়া যায়নি। আরেকটু পরিষ্কার ছবি দিয়ে চেষ্টা করুন।",
      qr_camera_denied: "ক্যামেরা চালু করা যায়নি — অনুগ্রহ করে ব্রাউজারে ক্যামেরা অনুমতি দিন।",

      // Verdict & Cards
      verdict_safe_pill: "নিরাপদ",
      verdict_suspicious_pill: "সন্দেহজনক",
      verdict_phish_pill: "বিপজ্জনক ফিশিং",
      verdict_safe_title: "নিরাপদ ওয়েবসাইট",
      verdict_suspicious_title: "সতর্ক থাকুন — সন্দেহজনক লিংক",
      verdict_phish_title: "বিপজ্জনক ফিশিং সাইট",
      pred_legit: "নিরাপদ",
      pred_phish: "ফিশিং",
      risk_band_legend: "০–৪৪% নিরাপদ · ৪৫–৬৯% সন্দেহজনক · ৭০–১০০% ফিশিং",

      export_json: "JSON সেভ",
      exported_json: "সেভ হয়েছে",
      print_report: "রিপোর্ট প্রিন্ট",

      // SHAP Panel
      shap_title: "কেন এই ফলাফল এলো? (AI ব্যাখ্যা)",
      shap_sub: "সহজ ভাষায় দেখুন কোন বিষয়গুলো ঝুঁকি বাড়িয়েছে বা নিরাপদ প্রমাণ করেছে।",
      shap_pulls_legit: "নিরাপদ হওয়ার প্রমাণ",
      shap_pushes_phish: "ঝুঁকি বাড়ানোর কারণ",
      shap_key_factors: "মূল কারণগুলো (সহজ ভাষায়)",

      // Technical Drawer
      drawer_toggle: "বিস্তারিত টেকনিক্যাল তথ্য দেখুন (৮৯টি ফিচার)",
      drawer_filter_ph: "ফিচারের নাম খুঁজুন...",
      drawer_col_label: "ফিচারের নাম",
      drawer_col_raw: "কোড কলাম",
      drawer_col_val: "মান",

      // Project Analysis Tab
      analysis_title: "প্রজেক্ট বিশ্লেষণ ও ডেটা অডিট",
      analysis_sub:
        "৩,৭০,৬১৪টি ইউনিক ওয়েবসাইট ডেটা, ৩টি AI মডেলের ফলাফল, ডেটা লিকেজ সমাধান এবং ব্যাখ্যাযোগ্যতা বিশ্লেষণ।",
      analysis_perf_title: "৩টি মডেলের তুলনামূলক পারফরম্যান্স",
      analysis_perf_sub: "প্রতিটি ডেটাসেটে সেরা মডেলের টেস্ট অ্যাকুরেসি এবং F1 স্কোর।",
      analysis_leak_title: "PhiUSIIL ডেটা লিকেজ অডিট",
      analysis_leak_sub: "URLSimilarityIndex == 100 কীভাবে আসল বনাম ফিশিং ডেটায় ছিল।",
      analysis_leak_pill: "ডেটা লিকেজ শনাক্ত",
      analysis_ablation_title: "লিকেজ সমাধানের ধাপ (Scenario A → B → C)",
      analysis_ablation_sub: "ভুয়া লিকেজ ও HTML ফিচার বাদ দিয়ে আসল রিয়েল-টাইম মডেল তৈরির ফলাফল।",
      analysis_cm_title: "টেস্ট কনফিউশন ম্যাট্রিক্স",
      analysis_cm_sub: "সঠিক ও ভুল শনাক্তকরণের আসল হিসাব (0 = নিরাপদ, 1 = ফিশিং)।",
      analysis_acc_lbl: "অ্যাকুরেসি",
      analysis_f1_lbl: "F1 স্কোর",
      analysis_xai_pill: "TreeSHAP যাচাইকৃত",
    },

    en: {
      nav_scanner: "Link Check",
      nav_analysis: "Project Analysis",

      hero_title: "Check if any Link, SMS, or QR is Safe",
      hero_sub:
        "Verify websites in seconds using 3 smart AI models with simple, plain-language reasons you can trust.",

      mode_url: "Link",
      mode_sms: "SMS Check",
      mode_qr: "QR Code",

      url_placeholder: "Paste any link to check (e.g. https://example.com)",
      scan_btn: "Scan",
      scanning_btn: "Checking...",
      scan_options: "Options",
      fusion_strategy: "Decision Mode",
      fusion_consensus: "Smart Consensus (Recommended)",
      fusion_weighted: "Accuracy-Weighted Average",
      fusion_average: "Simple Equal Average",
      live_dns_title: "Live Website & SSL Check",
      live_dns_sub: "Checks real SSL lock & page (3s max)",

      empty_title: "Ready to check any link, SMS, or QR code",
      empty_sub:
        "Paste a link above and tap Scan — our 3 AI models explain in plain language whether it is safe or risky.",

      // SMS Scanner
      sms_placeholder:
        "Paste any suspicious SMS or WhatsApp message here (bank alert, courier message, bKash/Nagad link)...",
      sms_sample_btn: "Try Sample Phishing SMS",
      sms_scan_btn: "Check SMS Links",
      sms_scanning_btn: "Checking...",
      sms_summary_title: "Links Found in This SMS",
      sms_links_found: "links found",
      sms_link_found_one: "link found",
      sms_no_links: "No website links were found in this message.",
      sms_shortener_tag: "Short Link",
      sms_click_hint: "Tap any link below to see its full safety score and plain-language reasons.",
      sms_sample_text:
        "URGENT: Your bKash account is temporarily restricted! Verify within 2 hours at bkash-verify-kyc.xyz/login?id=88412 or bit.ly/3x99Verify to avoid suspension. Official site: https://www.bkash.com",

      // QR Scanner
      qr_upload_title: "Upload QR Image",
      qr_upload_sub: "Choose a QR screenshot from your phone or computer",
      qr_camera_start: "Start Camera",
      qr_camera_stop: "Stop Camera",
      qr_camera_hint: "Point your camera at a QR code to inspect it safely without opening the link.",
      qr_payload_label: "Text Inside QR Code (Not Opened)",
      qr_no_url_note: "This QR code does not contain a website link.",
      qr_not_found: "Could not read a QR code from this image. Please try a clearer photo.",
      qr_camera_denied: "Camera access was denied or unavailable on this device.",

      // Verdict & Cards
      verdict_safe_pill: "SAFE",
      verdict_suspicious_pill: "SUSPICIOUS",
      verdict_phish_pill: "PHISHING RISK",
      verdict_safe_title: "Safe Website",
      verdict_suspicious_title: "Be Careful — Suspicious Link",
      verdict_phish_title: "Dangerous Phishing Site",
      pred_legit: "Safe",
      pred_phish: "Phishing",
      risk_band_legend: "0–44% Safe · 45–69% Suspicious · 70–100% Phishing",

      export_json: "Save JSON",
      exported_json: "Saved",
      print_report: "Print Report",

      // SHAP Panel
      shap_title: "Why did our AI decide this?",
      shap_sub: "Plain-language breakdown of the top signs that raised or lowered the risk score.",
      shap_pulls_legit: "Signs of a Safe Site",
      shap_pushes_phish: "Signs of Phishing Risk",
      shap_key_factors: "Key Reasons (Plain English)",

      // Technical Drawer
      drawer_toggle: "View Technical Details & All 89 Features",
      drawer_filter_ph: "Search features...",
      drawer_col_label: "Feature Name",
      drawer_col_raw: "Model Column",
      drawer_col_val: "Value",

      // Project Analysis Tab
      analysis_title: "Project Analysis & Data Audit",
      analysis_sub:
        "Verified results across 370,614 unique URLs, 3 AI models, data leakage removal, and SHAP vs. LIME explainability.",
      analysis_perf_title: "Model Accuracy Comparison",
      analysis_perf_sub: "Test accuracy and F1 score of the best model on each dataset.",
      analysis_leak_title: "PhiUSIIL Data Leakage Audit",
      analysis_leak_sub: "How often URLSimilarityIndex == 100 appeared in safe vs. phishing links.",
      analysis_leak_pill: "Leakage Found",
      analysis_ablation_title: "Leakage Removal Steps (Scenario A → B → C)",
      analysis_ablation_sub: "How removing leaked and HTML features produced a fast, honest real-time model.",
      analysis_cm_title: "Test Confusion Matrices",
      analysis_cm_sub: "Exact test prediction counts for each model (0 = Safe, 1 = Phishing).",
      analysis_acc_lbl: "Accuracy",
      analysis_f1_lbl: "F1 Score",
      analysis_xai_pill: "TreeSHAP Verified",
    },
  };

  window.PhishGuardI18n = {
    t(key, lang = "bn") {
      const table = DICT[lang] || DICT.bn;
      return table[key] ?? DICT.en[key] ?? key;
    },
    fusionLabel(mode, lang = "bn") {
      if (lang === "bn") {
        return (
          {
            consensus: "স্মার্ট কনসেনসাস",
            weighted: "অ্যাকুরেসি গড়",
            average: "সমান গড়",
          }[mode] || mode
        );
      }
      return (
        {
          consensus: "Smart Consensus",
          weighted: "Accuracy-Weighted",
          average: "Equal Average",
        }[mode] || mode
      );
    },
    statusPill(riskLevel, lang = "bn") {
      const t = (k) => this.t(k, lang);
      if (riskLevel === "Safe") return { cls: "status-safe", label: t("verdict_safe_pill") };
      if (riskLevel === "Legitimate") return { cls: "status-safe", label: t("pred_legit") };
      if (riskLevel === "Suspicious") return { cls: "status-suspicious", label: t("verdict_suspicious_pill") };
      if (riskLevel === "High Risk Phishing") return { cls: "status-phish", label: t("verdict_phish_pill") };
      if (riskLevel === "Phishing") return { cls: "status-phish", label: t("pred_phish") };
      return { cls: "status-neutral", label: riskLevel || "—" };
    },
    verdictTitle(riskLevel, lang = "bn") {
      if (riskLevel === "Safe") return this.t("verdict_safe_title", lang);
      if (riskLevel === "Suspicious") return this.t("verdict_suspicious_title", lang);
      return this.t("verdict_phish_title", lang);
    },
  };
})();
