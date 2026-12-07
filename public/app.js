

"use strict";

const translations = {
  ar: {
    private: "منصة خاصة",
    welcome: "مرحباً بك في NEXORA",
    loginSubtitle: "بوابة الدخول الآمنة لمنصة المعلومات والتحليلات العالمية",
    username: "اسم المستخدم",
    password: "كلمة المرور",
    signIn: "تسجيل الدخول",
    secure: "اتصال آمن ومخصص للمستخدمين المصرح لهم",
    controlCenter: "مركز المعلومات العالمي",
    dashboardTitle: "لوحة القيادة الرئيسية",
    signedInAs: "تم تسجيل الدخول باسم",
    logout: "تسجيل الخروج",
    heroTitle: "ذكاء عالمي. رؤية أوسع.",
    heroText: "بنية مركزية لإدارة المعلومات والبيانات والتحليلات العالمية.",
    systems: "الأنظمة الرئيسية",
    phaseOne: "المرحلة التأسيسية",
    markets: "الأسواق العالمية",
    marketsText: "بيانات الأسواق والأصول الرقمية",
    analytics: "التحليلات الذكية",
    analyticsText: "مؤشرات وتحليلات فنية متقدمة",
    intelligence: "المعلومات العالمية",
    intelligenceText: "مركز البيانات والأخبار العالمية",
    administration: "إدارة المنصة",
    administrationText: "إدارة النظام والصلاحيات والأمان",
    development: "قيد التطوير",
    active: "النظام الأساسي"
  },
  en: {
    private: "Private Platform",
    welcome: "Welcome to NEXORA",
    loginSubtitle: "Secure access to the global intelligence and analytics platform",
    username: "Username",
    password: "Password",
    signIn: "Sign In",
    secure: "Secure access for authorized users only",
    controlCenter: "GLOBAL INTELLIGENCE CENTER",
    dashboardTitle: "Main Dashboard",
    signedInAs: "Signed in as",
    logout: "Sign Out",
    heroTitle: "Global Intelligence. Broader Vision.",
    heroText: "A central platform for global information, data and analytics.",
    systems: "Core Systems",
    phaseOne: "Foundation Phase",
    markets: "Global Markets",
    marketsText: "Market and digital asset data",
    analytics: "Smart Analytics",
    analyticsText: "Advanced indicators and technical analysis",
    intelligence: "Global Intelligence",
    intelligenceText: "Global data and news center",
    administration: "Platform Administration",
    administrationText: "System management, permissions and security",
    development: "In Development",
    active: "Core System"
  }
};

let currentLanguage = localStorage.getItem("nexora_language") || "ar";

const loginView = document.getElementById("loginView");
const dashboardView = document.getElementById("dashboardView");
const loginForm = document.getElementById("loginForm");
const loginMessage = document.getElementById("loginMessage");
const languageBtn = document.getElementById("languageBtn");
const logoutBtn = document.getElementById("logoutBtn");
const currentUser = document.getElementById("currentUser");

function applyLanguage() {
  const language = translations[currentLanguage];

  document.documentElement.lang = currentLanguage;
  document.documentElement.dir = currentLanguage === "ar" ? "rtl" : "ltr";

  document.querySelectorAll("[data-i18n]").forEach(element => {
    const key = element.dataset.i18n;
    if (language[key]) element.textContent = language[key];
  });

  languageBtn.textContent = currentLanguage === "ar" ? "English" : "العربية";
  localStorage.setItem("nexora_language", currentLanguage);
}

function showDashboard(user) {
  loginView.classList.add("hidden");
  dashboardView.classList.remove("hidden");
  currentUser.textContent = user.username;
}

function showLogin() {
  dashboardView.classList.add("hidden");
  loginView.classList.remove("hidden");
}

async function checkSession() {
  try {
    const response = await fetch("/api/auth/me", {
      credentials: "same-origin",
      cache: "no-store"
    });

    if (!response.ok) {
      showLogin();
      return;
    }

    const data = await response.json();

    if (data.authenticated && data.user) {
      showDashboard(data.user);
    } else {
      showLogin();
    }
  } catch {
    showLogin();
  }
}

loginForm.addEventListener("submit", async event => {
  event.preventDefault();

  const username = document.getElementById("username").value.trim();
  const password = document.getElementById("password").value;

  const button = loginForm.querySelector("button[type='submit']");
  button.disabled = true;
  loginMessage.textContent = "";

  try {
    const response = await fetch("/api/auth/login", {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ username, password })
    });

    const data = await response.json();

    if (!response.ok) {
      loginMessage.textContent = data.error || "تعذر تسجيل الدخول";
      return;
    }

    loginForm.reset();
    showDashboard(data.user);
  } catch {
    loginMessage.textContent = "تعذر الاتصال بالخادم. حاول مرة أخرى.";
  } finally {
    button.disabled = false;
  }
});

logoutBtn.addEventListener("click", async () => {
  try {
    await fetch("/api/auth/logout", {
      method: "POST",
      credentials: "same-origin"
    });
  } finally {
    showLogin();
  }
});

languageBtn.addEventListener("click", () => {
  currentLanguage = currentLanguage === "ar" ? "en" : "ar";
  applyLanguage();
});

applyLanguage();
checkSession();
