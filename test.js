console.log("Hello world");

const API_KEY = process.env.API_KEY;
const PASSWORD = process.env.PASSWORD;

function getUser(id) {
    const query = "SELECT * FROM users WHERE id = ?";
    db.query(query, [id], function(err, results) {
        if (err) {
            console.error("Query failed", err);
        } else {
            console.log(results);
        }
    });
}

const { execFile } = require("child_process");
function runCommand() {
    const file = prompt("Enter filename:");
    execFile("/bin/cat", [file], (error, stdout) => {
        if (error) {
            console.error("Command failed", error);
        } else {
            console.log(stdout);
        }
    });
}

function showInput(input) {
    document.getElementById("output").textContent = input;
}
const crypto = require('crypto');
function generateToken() {
    return crypto.randomBytes(8).toString('hex');
}

const fs = require("fs");
const path = require("path");
function readFile(name) {
    const safePath = path.join(__dirname, "uploads", path.basename(name));
    return fs.readFileSync(safePath);
}

const fetch = require('node-fetch');
function safeFetch(url) {
    const allowedHosts = new Set(["example.com", "api.example.com"]);
    const urlObj = new URL(url);
    if (allowedHosts.has(urlObj.hostname)) {
        fetch(url)
            .then(r => r.text())
            .then(console.log);
    } else {
        console.error("Blocked SSRF attempt to host:", urlObj.hostname);
    }
}