// Deliberately bad code for demoing `tsuba scan examples/leaky-app`.
// None of these keys or endpoints are real.

const API_KEY = "AKIAIOSFODNN7EXAMPLE";        // hardcoded credential
const AWS_KEY_ID = "AKIAIOSFODNN7EXAMPLE";
const dbPassword = "hunter2hunter2";            // hardcoded password

const ENDPOINT = "http://api.leaky-shop.example/v1";  // cleartext API

function trackSignup(user) {
  mixpanel.track("signup", { email: user.email });    // tracking SDK
  console.log("signup for", user.email, "with", dbPassword);  // logging personal data
  localStorage.setItem("authToken", user.token);      // sensitive data in localStorage
}

export { API_KEY, ENDPOINT, trackSignup };
