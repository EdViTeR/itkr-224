document.addEventListener("DOMContentLoaded", function () {

    const registerButton = document.querySelector(".primary-button");
    const loginButton = document.querySelector(".login-button");

    if (registerButton) {
        registerButton.addEventListener("click", function (event) {
            event.preventDefault();
            window.location.href = "/register";
        });
    }

    if (loginButton) {
        loginButton.addEventListener("click", function (event) {
            event.preventDefault();
            alert("Модуль авторизации будет подключён на следующем этапе.");
        });
    }

});