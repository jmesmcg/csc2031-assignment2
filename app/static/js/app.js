// Minimal JS skeleton
// All inline scripts must use CSP nonce in templates

document.addEventListener("DOMContentLoaded", function() {
    console.log("Secure Flask App initialized.");

    // Example: simple Greet Me button functionality
    const greetBtn = document.getElementById("greetBtn");
    if (greetBtn) {
        greetBtn.addEventListener("click", function() {
            const name = prompt("Enter your name:");
            if (name) {
                alert(`Hello, ${name}! Welcome to the Secure Flask App.`);
            }
        });
    }
});
