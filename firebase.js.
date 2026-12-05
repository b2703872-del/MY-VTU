
import { initializeApp } from "https://www.gstatic.com/firebasejs/13.4.0/firebase-app.js";

import {
  getAuth,
  signInWithCustomToken,
  onAuthStateChanged,
  signOut,
  RecaptchaVerifier,
  signInWithPhoneNumber
} from "https://www.gstatic.com/firebasejs/13.4.0/firebase-auth.js";

import {
  getFirestore
} from "https://www.gstatic.com/firebasejs/13.4.0/firebase-firestore.js";

const firebaseConfig = {
  apiKey: "AIzaSyASdJu4Z_LdZ-aCMFTBoJIdHuZgJcLDO_c",
  authDomain: "my-vtu-beb49.firebaseapp.com",
  projectId: "my-vtu-beb49",
  storageBucket: "my-vtu-beb49.firebasestorage.app",
  messagingSenderId: "166468235960",
  appId: "1:166468235960:web:298d6011e8a9e64ae93a4d",
  measurementId: "G-K3DBM3T5PM"
};

const app = initializeApp(firebaseConfig);
const auth = getAuth(app);
const db = getFirestore(app);

auth.languageCode = "en";

export {
  app,
  auth,
  db,
  signInWithCustomToken,
  onAuthStateChanged,
  signOut,
  RecaptchaVerifier,
  signInWithPhoneNumber
};
