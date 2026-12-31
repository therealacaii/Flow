// Standalone L0 probe. Both adapters time the start of graph drawing, not presentation.
#include <array>
#include <chrono>
#include <clocale>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string>

#ifdef FLOW_GTK
#include <adwaita.h>
#else
#include <QApplication>
#include <QComboBox>
#include <QLineEdit>
#include <QPainter>
#include <QTimer>
#include <QVBoxLayout>
#endif

namespace {
using Clock = std::chrono::steady_clock;
using Time = Clock::time_point;
constexpr int servers = 4096, points = 60, skip = 5, count = 40;
Time start, request, callback;
struct Sample { double signal, draw; };
std::array<Sample, count> samples;
double first, scale;
int pss, step = 0, selected = 0;
bool forward, backward;
enum class Phase { opening, idle, waitingSignal, waitingDraw, done };
Phase phase = Phase::opening;

void later(int ms, void (*fn)());
void checkFocus();
void choose(int index);
void invalidate();
void finish();

double ms(Time from, Time to) {
    return std::chrono::duration<double, std::milli>(to - from).count();
}

int memory() {
    std::ifstream file("/proc/self/smaps_rollup");
    std::string line;
    int kib;
    while (std::getline(file, line))
        if (std::sscanf(line.c_str(), "Pss: %d kB", &kib) == 1) return kib;
    std::fputs("Cannot read Pss from smaps_rollup\n", stderr);
    std::exit(2);
}

std::string name(int i) {
    char text[32];
    std::snprintf(text, sizeof text, "Server %04d", i + 1);
    return text;
}

int target() { return ((step + 1) * 1597) % servers; }

void next() {
    int index = target();
    phase = Phase::waitingSignal;
    request = Clock::now();
    choose(index);
}

void changed(int index) {
    auto now = Clock::now();
    if (phase != Phase::waitingSignal || index != target()) return;
    callback = now;
    selected = index;
    phase = Phase::waitingDraw;
    invalidate();
}

void drawing() {
    auto now = Clock::now();
    if (phase == Phase::opening) {
        first = ms(start, now);
        phase = Phase::idle;
        later(500, [] {
            pss = memory();
            checkFocus();
            later(100, next);
        });
    } else if (phase == Phase::waitingDraw) {
        if (step >= skip) samples[step - skip] = {ms(request, callback), ms(request, now)};
        phase = Phase::idle;
        if (++step == skip + count) {
            phase = Phase::done;
            later(25, finish);
        } else {
            later(25, next);
        }
    }
}

template<class Add>
void graph(double w, double h, Add add) {
    for (int i = 0; i < points; ++i)
        add(2 + (w - 4) * i / (points - 1),
            4 + (h - 8) * ((i * i + 17 * i + selected) % 101) / 100.);
}

#ifdef FLOW_GTK
GMainLoop *loop;
GtkWidget *window, *field, *combo, *chart;
void later(int delay, void (*fn)()) {
    using Task = void (*)();
    g_timeout_add_once(delay, [](gpointer data) {
        auto task = static_cast<Task *>(data);
        (*task)();
        delete task;
    }, new Task(fn));
}
void finish() { g_main_loop_quit(loop); }
void choose(int i) { gtk_drop_down_set_selected(GTK_DROP_DOWN(combo), i); }
void invalidate() { gtk_widget_queue_draw(chart); }
bool focused(GtkWidget *widget) {
    auto child = gtk_window_get_focus(GTK_WINDOW(window));
    return child && (child == widget || gtk_widget_is_ancestor(child, widget));
}
void checkFocus() {
    gtk_widget_grab_focus(field);
    forward = focused(field) && gtk_widget_child_focus(window, GTK_DIR_TAB_FORWARD)
              && focused(combo);
    backward = focused(combo) && gtk_widget_child_focus(window, GTK_DIR_TAB_BACKWARD)
               && focused(field);
    scale = gdk_surface_get_scale(gtk_native_get_surface(GTK_NATIVE(window)));
}
void draw(GtkDrawingArea *, cairo_t *cr, int w, int h, gpointer) {
    drawing();
    cairo_set_source_rgb(cr, 0.1, 0.5, 0.8);
    cairo_set_line_width(cr, 2);
    graph(w, h, [cr](double x, double y) { cairo_line_to(cr, x, y); });
    cairo_stroke(cr);
}
void run() {
    adw_init();
    loop = g_main_loop_new(nullptr, FALSE);
    window = adw_window_new();
    gtk_window_set_title(GTK_WINDOW(window), "Flow L0");
    gtk_window_set_default_size(GTK_WINDOW(window), 480, 320);
    auto box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_widget_set_margin_start(box, 16);
    gtk_widget_set_margin_end(box, 16);
    gtk_widget_set_margin_top(box, 16);
    gtk_widget_set_margin_bottom(box, 16);
    adw_window_set_content(ADW_WINDOW(window), box);
    field = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(field), "Server name");
    auto model = gtk_string_list_new(nullptr);
    for (int i = 0; i < servers; ++i) gtk_string_list_append(model, name(i).c_str());
    combo = gtk_drop_down_new(G_LIST_MODEL(model), nullptr);
    chart = gtk_drawing_area_new();
    gtk_widget_set_vexpand(chart, TRUE);
    gtk_drawing_area_set_draw_func(GTK_DRAWING_AREA(chart), draw, nullptr, nullptr);
    for (auto item : {field, combo, chart}) gtk_box_append(GTK_BOX(box), item);
    g_signal_connect(combo, "notify::selected", G_CALLBACK(+[](GtkDropDown *d, GParamSpec *, gpointer) {
        changed(gtk_drop_down_get_selected(d));
    }), nullptr);
    gtk_window_present(GTK_WINDOW(window));
    g_main_loop_run(loop);
    gtk_window_destroy(GTK_WINDOW(window));
    g_main_loop_unref(loop);
}
#else
class Window : public QWidget {
public:
    using QWidget::focusNextPrevChild;
};
class Chart : public QWidget {
    void paintEvent(QPaintEvent *) override {
        drawing();
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing);
        painter.setPen(QPen(QColor::fromRgbF(.1, .5, .8), 2));
        QPolygonF line;
        graph(width(), height(), [&](double x, double y) { line << QPointF(x, y); });
        painter.drawPolyline(line);
    }
};
Window *window;
QComboBox *combo;
QLineEdit *field;
Chart *chart;
void later(int delay, void (*fn)()) { QTimer::singleShot(delay, fn); }
void finish() { QApplication::quit(); }
void choose(int i) { combo->setCurrentIndex(i); }
void invalidate() { chart->update(); }
void checkFocus() {
    field->setFocus();
    forward = window->focusWidget() == field && window->focusNextPrevChild(true)
              && window->focusWidget() == combo;
    backward = window->focusWidget() == combo && window->focusNextPrevChild(false)
               && window->focusWidget() == field;
    scale = window->devicePixelRatioF();
}
void run() {
    Window root;
    window = &root;
    window->setWindowTitle("Flow L0");
    window->resize(480, 320);
    auto box = new QVBoxLayout(window);
    box->setSpacing(12);
    box->setContentsMargins(16, 16, 16, 16);
    field = new QLineEdit;
    field->setPlaceholderText("Server name");
    combo = new QComboBox;
    QStringList names;
    for (int i = 0; i < servers; ++i) names << QString::fromStdString(name(i));
    combo->addItems(names);
    names.clear();
    chart = new Chart;
    box->addWidget(field);
    box->addWidget(combo);
    box->addWidget(chart, 1);
    QObject::connect(combo, &QComboBox::currentIndexChanged, changed);
    window->show();
    QApplication::exec();
}
#endif
}

int main(int argc, char **argv) {
    start = Clock::now();
#ifndef FLOW_GTK
    QApplication app(argc, argv);
#endif
    run();
    if (phase != Phase::done) return 1;
    std::setlocale(LC_NUMERIC, "C");
    std::printf("{\"first_graph_draw_ms\":%.6f,\"pss_kib\":%d,\"surface_scale\":%.3f,"
                "\"focus_forward\":%s,\"focus_backward\":%s,\"warmup\":%d,"
                "\"synthetic_selection_ms\":[", first, pss, scale,
                forward ? "true" : "false", backward ? "true" : "false", skip);
    for (int i = 0; i < count; ++i)
        std::printf("%s{\"callback\":%.6f,\"graph_draw\":%.6f}",
                    i ? "," : "", samples[i].signal, samples[i].draw);
    std::puts("]}");
}
