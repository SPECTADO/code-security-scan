use std::process::Command;

pub struct Repo;

impl Repo {
    pub fn find(&self, id: &str) -> String {
        format!("user {id}")
    }
}

pub async fn get_user(id: String) -> String {
    let repo = Repo;
    repo.find(&id)
}

pub async fn create_user(name: String) -> String {
    let out = Command::new("useradd").arg(&name).output().unwrap();
    unsafe { std::str::from_utf8_unchecked(&out.stdout).to_string() }
}

#[get("/legacy")]
async fn legacy() -> &'static str {
    "x"
}
