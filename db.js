const mysql = require("mysql2");

const db = mysql.createConnection({
    host: "localhost",
    user: "root",
    password: "Raja786#@",
    database: "foodie_hub"
});

db.connect((err)=>{
    if(err){
        console.log("Database connection failed")
        return;
    }
    console.log("Database connected")
}
)

module.exports = db;