#pragma once

#include <QObject>
#include <QWindow>
#include <QGuiApplication>
#include <QTimer>
#include <QtMath>
#include <functional>
#include <qpa/qplatformnativeinterface.h>
#include <QtWaylandClient/QWaylandClientExtension>
#include "qwayland-tech-blur-v1.h"
#include <QtWaylandClient/private/qwayland-wayland.h>

class TechBruteBlurManager final : public QWaylandClientExtensionTemplate<TechBruteBlurManager>,
                                   public QtWayland::tech_blur_manager_v1 {
    Q_OBJECT
public:
    TechBruteBlurManager() : QWaylandClientExtensionTemplate<TechBruteBlurManager>(1) {}
    bool supportsBlur() const { return supports_; }
    std::function<void()> changed;
protected:
    void tech_blur_manager_v1_capabilities(uint32_t flags) override {
        const bool next = (flags & 1u) != 0;
        if (next != supports_) { supports_ = next; if (changed) changed(); }
    }
private:
    bool supports_ = false;
};

class TechBruteWaylandCompositor final : public QWaylandClientExtensionTemplate<TechBruteWaylandCompositor>,
                                         public QtWayland::wl_compositor {
public:
    TechBruteWaylandCompositor() : QWaylandClientExtensionTemplate<TechBruteWaylandCompositor>(4) {}
};

// Requests compositor-owned techBlur for the complete rounded application
// surface. If the compositor does not advertise techBlur, this safely does
// nothing; the GUI never substitutes a fake in-window blur.
class TechBruteBlur final : public QObject {
    Q_OBJECT
public:
    explicit TechBruteBlur(QWindow *window)
        : QObject(window), window_(window), manager_(new TechBruteBlurManager),
          compositor_(new TechBruteWaylandCompositor) {
        timer_.setSingleShot(true);
        timer_.setInterval(16);
        connect(&timer_, &QTimer::timeout, this, &TechBruteBlur::apply);
        connect(manager_, &QWaylandClientExtension::activeChanged, this, &TechBruteBlur::schedule);
        manager_->changed = [this] { schedule(); };
        connect(compositor_, &QWaylandClientExtension::activeChanged, this, &TechBruteBlur::schedule);
        connect(window_, &QWindow::visibleChanged, this, [this](bool visible) {
            if (!visible) release();
            else schedule();
        });
        connect(window_, &QWindow::widthChanged, this, &TechBruteBlur::schedule);
        connect(window_, &QWindow::heightChanged, this, &TechBruteBlur::schedule);
        schedule();
    }
    ~TechBruteBlur() override { release(); }

private:
    static void addRounded(wl_region *region, const QRect &rect, int radius) {
        if (rect.width() <= 0 || rect.height() <= 0) return;
        radius = qBound(0, radius, qMin(rect.width(), rect.height()) / 2);
        if (!radius) { wl_region_add(region, rect.x(), rect.y(), rect.width(), rect.height()); return; }
        for (int row = 0; row < radius; ++row) {
            const qreal dy = radius - row - 0.5;
            const int inset = radius - int(std::floor(std::sqrt(qreal(radius) * radius - dy * dy)));
            const int width = rect.width() - 2 * inset;
            if (width <= 0) continue;
            wl_region_add(region, rect.x() + inset, rect.y() + row, width, 1);
            wl_region_add(region, rect.x() + inset, rect.y() + rect.height() - 1 - row, width, 1);
        }
        wl_region_add(region, rect.x(), rect.y() + radius, rect.width(), rect.height() - 2 * radius);
    }
    void schedule() { if (!timer_.isActive()) timer_.start(); }
    void release() {
        if (effect_) { tech_blur_surface_v1_destroy(effect_); effect_ = nullptr; }
        surface_ = nullptr;
    }
    void apply() {
        if (!window_->isVisible() || !manager_->isActive() || !manager_->supportsBlur() ||
            !compositor_->isActive()) return;
        auto *native = QGuiApplication::platformNativeInterface();
        if (!native) return;
        auto *surface = static_cast<wl_surface *>(native->nativeResourceForWindow("surface", window_));
        if (!surface) return;
        if (surface != surface_) { release(); surface_ = surface; }
        if (!effect_) effect_ = manager_->get_surface(surface);
        if (!effect_) return;
        wl_region *region = compositor_->create_region();
        if (!region) return;
        addRounded(region, QRect(0, 0, window_->width(), window_->height()), 24);
        tech_blur_surface_v1_set_blur_region(effect_, region);
        wl_region_destroy(region);
        window_->requestUpdate();
    }
    QWindow *window_;
    TechBruteBlurManager *manager_;
    TechBruteWaylandCompositor *compositor_;
    QTimer timer_;
    wl_surface *surface_ = nullptr;
    tech_blur_surface_v1 *effect_ = nullptr;
};
