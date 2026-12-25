// rda e2e fixture: stripped C++ with classes, vtables and RTTI.
// Built with: g++ -O2 -s -o shapes shapes.cpp
#include <cstdio>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace geo {
struct Shape {
    virtual ~Shape() = default;
    virtual double area() const = 0;
    virtual const char *name() const = 0;
};
struct Rect : Shape {
    double w, h;
    Rect(double w, double h) : w(w), h(h) {}
    double area() const override { return w * h; }
    const char *name() const override { return "rect"; }
};
struct Circle : Shape {
    double r;
    explicit Circle(double r) : r(r) {
        if (r < 0) throw std::invalid_argument("negative radius");
    }
    double area() const override { return 3.14159 * r * r; }
    const char *name() const override { return "circle"; }
};
class Registry {
    std::map<std::string, std::vector<std::unique_ptr<Shape>>> by_kind_;
  public:
    void add(std::unique_ptr<Shape> s) { by_kind_[s->name()].push_back(std::move(s)); }
    double total(const std::string &kind) const {
        auto it = by_kind_.find(kind);
        double t = 0;
        if (it != by_kind_.end())
            for (auto &s : it->second) t += s->area();
        return t;
    }
};
} // namespace geo

int main(int argc, char **argv) {
    geo::Registry reg;
    for (int i = 1; i < argc; i++) {
        try {
            double v = std::stod(argv[i]);
            if (v > 10) reg.add(std::make_unique<geo::Rect>(v, v / 2));
            else reg.add(std::make_unique<geo::Circle>(v));
        } catch (const std::exception &e) {
            std::fprintf(stderr, "skip %s: %s\n", argv[i], e.what());
        }
    }
    std::printf("rect %.2f circle %.2f\n", reg.total("rect"), reg.total("circle"));
}
