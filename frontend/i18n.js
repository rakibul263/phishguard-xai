/* PhishGuard XAI — Modular English / Bangla (EN / বাংলা) Dictionary */

(() => {
  "use strict";

  const DICT = {
    en: {
      nav_scanner: "URL Scanner",
      nav_thesis: "Thesis Analytics",

      hero_title: "Explainable Phishing URL Analysis",
      hero_sub:
        "Evaluate any URL, SMS message, or QR code across three independent phishing models with Consensus-Aware Fusion and real-time TreeSHAP attribution.",

      mode_url: "URL Scan",
      mode_sms: "SMS Scanner",
      mode_qr: "QR Scanner",

      url_placeholder: "Paste any website URL to inspect, e.g. https://example.com",
      scan_btn: "Scan URL",
      scanning_btn: "Scanning",
      scan_options: "Scan Options",
      fusion_strategy: "Fusion Strategy",
      fusion_consensus: "Consensus-Aware Fusion (Default)",
      fusion_weighted: "Accuracy-Weighted Soft-Voting",
      fusion_average: "Equal-Weight Average",
      live_dns_title: "Live DNS & HTML Check",
      live_dns_sub: "3s timeout · Neutral fallback",

      empty_title: "Ready to inspect a link, SMS, or QR code",
      empty_sub:
        "Analyzes 89 lexical, certificate, and structural features across Mendeley Lexical, UCI Hybrid, and PhiUSIIL URL-Only.",

      // SMS Scanner
      sms_placeholder:
        "Paste any suspicious SMS or WhatsApp message here (e.g. bank alert, courier link, bKash/Nagad verification)...",
      sms_sample_btn: "Sample Phishing SMS",
      sms_scan_btn: "Scan SMS Links",
      sms_scanning_btn: "Scanning SMS",
      sms_summary_title: "SMS Link Inspection Summary",
      sms_links_found: "links extracted",
      sms_link_found_one: "link extracted",
      sms_no_links: "No website links were detected in this message.",
      sms_shortener_tag: "Shortener",
      sms_click_hint: "Click any extracted link below to view its full 3-model verdict and SHAP explanation.",
      sms_sample_text:
        "URGENT: Your bKash account has been temporarily restricted! Verify your KYC within 2 hours at bkash-verify-kyc.xyz/login?id=88412 or bit.ly/3x99Verify to avoid suspension. Support: https://www.bkash.com",

      // QR Scanner
      qr_upload_title: "Upload QR Code Image",
      qr_upload_sub: "Drop a PNG/JPG QR screenshot or click to browse",
      qr_camera_start: "Start Live Camera",
      qr_camera_stop: "Stop Camera",
      qr_camera_hint: "Point your camera at a QR code to decode it safely without opening the link.",
      qr_payload_label: "Decoded QR Payload (Not Opened Automatically)",
      qr_no_url_note: "Decoded text does not contain a web URL. No automatic link scan was triggered.",
      qr_not_found: "No QR code could be decoded from this image. Try a clearer or closer image.",
      qr_camera_denied: "Camera access was denied or unavailable on this device.",

      // Verdict & Cards
      verdict_safe_pill: "SAFE",
      verdict_suspicious_pill: "SUSPICIOUS",
      verdict_phish_pill: "PHISHING",
      verdict_safe_title: "Legitimate Website",
      verdict_suspicious_title: "Suspicious URL",
      verdict_phish_title: "High Risk Phishing",
      pred_legit: "Legitimate",
      pred_phish: "Phishing",

      export_json: "Export JSON",
      exported_json: "Exported",
      print_report: "Print Report",

      // SHAP Panel
      shap_title: "Explainability Insights",
      shap_sub: "Top 6 TreeSHAP drivers showing why this model reached its decision.",
      shap_pulls_legit: "Pulls toward Legitimate",
      shap_pushes_phish: "Pushes toward Phishing",
      shap_key_factors: "Key Decision Factors",

      // Technical Drawer
      drawer_toggle: "Inspect Extracted Features & Raw Telemetry (89 Features)",
      drawer_filter_ph: "Filter feature name",
      drawer_col_label: "Human Label",
      drawer_col_raw: "Model Column",
      drawer_col_val: "Value",

      // Thesis Dashboard
      thesis_title: "Thesis Research & Leakage Audit",
      thesis_sub:
        "Verified multi-dataset benchmarks across 370,614 unique URLs, PhiUSIIL leakage ablation, and SHAP vs. LIME findings.",
      thesis_perf_title: "Best Model Performance by Dataset",
      thesis_perf_sub: "Stratified 80:20 holdout accuracy and F1-score.",
      thesis_leak_title: "PhiUSIIL Data Leakage Audit",
      thesis_leak_sub: "Prevalence of URLSimilarityIndex == 100 by class.",
      thesis_leak_pill: "Target Leakage",
      thesis_ablation_title: "PhiUSIIL Ablation Study (Scenario A → B → C)",
      thesis_ablation_sub: "Progressive removal of target leakage and crawl-dependent HTML features.",
      thesis_cm_title: "Holdout Confusion Matrices",
      thesis_cm_sub: "Verified test counts for best-performing estimators (0 = Legitimate, 1 = Phishing).",
      thesis_acc_lbl: "Test Accuracy",
      thesis_f1_lbl: "F1 Score",
      thesis_xai_pill: "TreeSHAP Verified",
    },

    bn: {
      nav_scanner: "লিংক স্ক্যানার",
      nav_thesis: "থিসিস বিশ্লেষণ",

      hero_title: "ব্যাখ্যাযোগ্য ফিশিং ওয়েবসাইট শনাক্তকরণ",
      hero_sub:
        "তিনটি স্বাধীন মেশিন লার্নিং মডেল, কনসেনসাস ফিউশন এবং রিয়েল-টাইম TreeSHAP ব্যাখ্যার মাধ্যমে যেকোনো URL, SMS বা QR কোড যাচাই করুন।",

      mode_url: "URL স্ক্যান",
      mode_sms: "SMS স্ক্যানার",
      mode_qr: "QR স্ক্যানার",

      url_placeholder: "যেকোনো ওয়েবসাইটের লিংক এখানে পেস্ট করুন, যেমন https://example.com",
      scan_btn: "স্ক্যান করুন",
      scanning_btn: "যাচাই হচ্ছে",
      scan_options: "স্ক্যান অপশন",
      fusion_strategy: "ফিউশন পদ্ধতি",
      fusion_consensus: "কনসেনসাস-অ্যাওয়্যার ফিউশন (ডিফল্ট)",
      fusion_weighted: "অ্যাকুরেসি-ওয়েটেড ফিউশন",
      fusion_average: "সমান গড় (Equal Average)",
      live_dns_title: "লাইভ DNS ও HTML যাচাই",
      live_dns_sub: "৩ সেকেন্ড টাইমআউট · নিরপেক্ষ ফলব্যাক",

      empty_title: "লিংক, SMS বা QR কোড যাচাইয়ের জন্য প্রস্তুত",
      empty_sub:
        "Mendeley, UCI Hybrid এবং PhiUSIIL URL-Only মডেলের ৮৯টি নিরাপত্তা ফিচার দিয়ে তাৎক্ষণিক বিশ্লেষণ করে।",

      // SMS Scanner
      sms_placeholder:
        "সন্দেহজনক যেকোনো SMS বা WhatsApp মেসেজ এখানে পেস্ট করুন (যেমন ব্যাংক অ্যালার্ট, বিকাশ/নগদ ভেরিফিকেশন বা পার্সেল লিংক)...",
      sms_sample_btn: "স্যাম্পল ফিশিং SMS",
      sms_scan_btn: "SMS লিংক যাচাই করুন",
      sms_scanning_btn: "SMS বিশ্লেষণ হচ্ছে",
      sms_summary_title: "SMS লিংক বিশ্লেষণের সারসংক্ষেপ",
      sms_links_found: "টি লিংক পাওয়া গেছে",
      sms_link_found_one: "টি লিংক পাওয়া গেছে",
      sms_no_links: "এই মেসেজের ভেতর কোনো ওয়েবসাইট লিংক পাওয়া যায়নি।",
      sms_shortener_tag: "শর্টনার লিংক",
      sms_click_hint: "পূর্ণাঙ্গ ৩-মডেল ফলাফল ও SHAP ব্যাখ্যা দেখতে নিচের যেকোনো লিংকে ক্লিক করুন।",
      sms_sample_text:
        "জরুরি বিজ্ঞপ্তি: আপনার bKash অ্যাকাউন্ট সাময়িকভাবে বন্ধ করা হয়েছে! ২ ঘণ্টার মধ্যে KYC যাচাই করুন bkash-verify-kyc.xyz/login?id=88412 অথবা bit.ly/3x99Verify লিংকে। অফিসিয়াল সাইট: https://www.bkash.com",

      // QR Scanner
      qr_upload_title: "QR কোড ছবি আপলোড করুন",
      qr_upload_sub: "PNG/JPG QR ছবি এখানে ছাড়ুন বা ক্লিক করে বেছে নিন",
      qr_camera_start: "লাইভ ক্যামেরা চালু করুন",
      qr_camera_stop: "ক্যামেরা বন্ধ করুন",
      qr_camera_hint: "লিংক অটোমেটিক না খুলেই নিরাপদভাবে যাচাই করতে ক্যামেরা QR কোডের সামনে ধরুন।",
      qr_payload_label: "ডিকোড করা QR তথ্য (স্বয়ংক্রিয়ভাবে খোলা হয়নি)",
      qr_no_url_note: "এই QR কোডের ভেতর কোনো ওয়েবসাইট URL পাওয়া যায়নি।",
      qr_not_found: "এই ছবি থেকে কোনো QR কোড পড়া যায়নি। অনুগ্রহ করে আরও স্পষ্ট ছবি দিন।",
      qr_camera_denied: "ক্যামেরা অনুমতি পাওয়া যায়নি বা এই ডিভাইসে ক্যামেরা চালু করা যাচ্ছে না।",

      // Verdict & Cards
      verdict_safe_pill: "নিরাপদ",
      verdict_suspicious_pill: "সন্দেহজনক",
      verdict_phish_pill: "উচ্চ ঝুঁকিপূর্ণ ফিশিং",
      verdict_safe_title: "নিরাপদ ওয়েবসাইট",
      verdict_suspicious_title: "সন্দেহজনক লিংক",
      verdict_phish_title: "উচ্চ ঝুঁকিপূর্ণ ফিশিং",
      pred_legit: "নিরাপদ",
      pred_phish: "ফিশিং",

      export_json: "JSON ডাউনলোড",
      exported_json: "ডাউনলোড হয়েছে",
      print_report: "রিপোর্ট প্রিন্ট",

      // SHAP Panel
      shap_title: "সিদ্ধান্তের ব্যাখ্যা (SHAP)",
      shap_sub: "মডেলটি কেন এই ফলাফল দিল তা শীর্ষ ৬টি প্রভাবশালী ফিচারে দেখানো হয়েছে।",
      shap_pulls_legit: "নিরাপদ হওয়ার পক্ষে প্রভাব",
      shap_pushes_phish: "ফিশিং ঝুঁকি বাড়ানোর প্রভাব",
      shap_key_factors: "মূল সিদ্ধান্তের কারণসমূহ",

      // Technical Drawer
      drawer_toggle: "বিস্তারিত ফিচার ও নেটওয়ার্ক তথ্য দেখুন (৮৯টি ফিচার)",
      drawer_filter_ph: "ফিচারের নাম খুঁজুন",
      drawer_col_label: "সহজ নাম",
      drawer_col_raw: "মডেল কলাম",
      drawer_col_val: "মান",

      // Thesis Dashboard
      thesis_title: "থিসিস গবেষণা ও ডেটা লিকেজ অডিট",
      thesis_sub:
        "৩,৭০,৬১৪টি ইউনিক URL-এর ওপর ৩টি ডেটাসেটের তুলনামূলক ফলাফল, PhiUSIIL লিকেজ অ্যাবলেশন ও SHAP বনাম LIME বিশ্লেষণ।",
      thesis_perf_title: "ডেটাসেট অনুযায়ী সেরা মডেলের পারফরম্যান্স",
      thesis_perf_sub: "৮০:২০ স্ট্র্যাটিফায়েড টেস্ট অ্যাকুরেসি এবং F1 স্কোর।",
      thesis_leak_title: "PhiUSIIL ডেটা লিকেজ অডিট",
      thesis_leak_sub: "শ্রেণিভেদে URLSimilarityIndex == 100-এর উপস্থিতি।",
      thesis_leak_pill: "টার্গেট লিকেজ",
      thesis_ablation_title: "PhiUSIIL অ্যাবলেশন স্টাডি (Scenario A → B → C)",
      thesis_ablation_sub: "ডেটা লিকেজ ও HTML ফিচার বাদ দিয়ে বিশুদ্ধ URL মডেল তৈরি।",
      thesis_cm_title: "হোল্ডআউট কনফিউশন ম্যাট্রিক্স",
      thesis_cm_sub: "সেরা মডেলগুলোর প্রকৃত টেস্ট ফলাফল (0 = নিরাপদ, 1 = ফিশিং)।",
      thesis_acc_lbl: "টেস্ট অ্যাকুরেসি",
      thesis_f1_lbl: "F1 স্কোর",
      thesis_xai_pill: "TreeSHAP যাচাইকৃত",
    },
  };

  window.PhishGuardI18n = {
    t(key, lang = "en") {
      const table = DICT[lang] || DICT.en;
      return table[key] ?? DICT.en[key] ?? key;
    },
    fusionLabel(mode, lang = "en") {
      if (lang === "bn") {
        return (
          {
            consensus: "কনসেনসাস-অ্যাওয়্যার",
            weighted: "অ্যাকুরেসি-ওয়েটেড",
            average: "সমান গড়",
          }[mode] || mode
        );
      }
      return (
        {
          consensus: "Consensus-Aware",
          weighted: "Accuracy-Weighted",
          average: "Equal-Weight",
        }[mode] || mode
      );
    },
    statusPill(riskLevel, lang = "en") {
      const t = (k) => this.t(k, lang);
      if (riskLevel === "Safe") return { cls: "status-safe", label: t("verdict_safe_pill") };
      if (riskLevel === "Legitimate") return { cls: "status-safe", label: t("pred_legit") };
      if (riskLevel === "Suspicious") return { cls: "status-suspicious", label: t("verdict_suspicious_pill") };
      if (riskLevel === "High Risk Phishing") return { cls: "status-phish", label: t("verdict_phish_pill") };
      if (riskLevel === "Phishing") return { cls: "status-phish", label: t("pred_phish") };
      return { cls: "status-neutral", label: riskLevel || "—" };
    },
    verdictTitle(riskLevel, lang = "en") {
      if (riskLevel === "Safe") return this.t("verdict_safe_title", lang);
      if (riskLevel === "Suspicious") return this.t("verdict_suspicious_title", lang);
      return this.t("verdict_phish_title", lang);
    },
  };
})();
