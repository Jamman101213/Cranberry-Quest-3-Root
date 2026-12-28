mod q7b;
mod q7k;
mod q7v;
mod q7x;

fn main() {
    if q7k::f7().is_err() {
        std::process::exit(97);
    }
    q7x::mpfr2e();
}
