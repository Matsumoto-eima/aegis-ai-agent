// このファイルを config.js にコピーして、ご自身のAWS環境URLを入力してください。
// ※ config.js は .gitignore により GitHub へはアップロードされません。
window.AEGIS_CONFIG = {
  COGNITO_DOMAIN: "https://your-cognito-domain.auth.us-east-1.amazoncognito.com",
  CLIENT_ID: "your_cognito_app_client_id",
  BASE_API_URL: "https://your-lambda-function-url.lambda-url.us-east-1.on.aws"
};
