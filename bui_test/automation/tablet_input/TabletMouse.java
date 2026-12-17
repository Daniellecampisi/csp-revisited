import android.os.SystemClock;
import android.view.InputDevice;
import android.view.InputEvent;
import android.view.MotionEvent;
import java.lang.reflect.Method;

/** Shell-only source=mouse injection. This is not a touchscreen tap or a kernel event. */
public final class TabletMouse {
    private static Object manager;
    private static Method inject;
    private static float x, y;
    private static long downTime;
    private static void emit(int action, int buttons, int actionButton, float wheel) throws Exception {
        MotionEvent.PointerProperties props = new MotionEvent.PointerProperties();
        props.id = 0; props.toolType = MotionEvent.TOOL_TYPE_MOUSE;
        MotionEvent.PointerCoords coords = new MotionEvent.PointerCoords();
        coords.x = x; coords.y = y; coords.pressure = buttons == 0 ? 0 : 1;
        coords.setAxisValue(MotionEvent.AXIS_VSCROLL, wheel);
        MotionEvent event = MotionEvent.obtain(downTime, SystemClock.uptimeMillis(), action, 1,
            new MotionEvent.PointerProperties[]{props}, new MotionEvent.PointerCoords[]{coords},
            0, buttons, 1, 1, 0, 0, InputDevice.SOURCE_MOUSE, 0);
        if (actionButton != 0) {
            MotionEvent.class.getMethod("setActionButton", int.class).invoke(event, actionButton);
        }
        Object accepted = inject.invoke(manager, event, 2);
        System.out.println("action=" + action + " source=" + event.getSource() +
            " buttons=" + buttons + " actionButton=" + actionButton + " accepted=" + accepted);
        event.recycle(); SystemClock.sleep(80);
    }
    public static void main(String[] args) throws Exception {
        Class<?> cls = Class.forName("android.hardware.input.InputManagerGlobal");
        manager = cls.getMethod("getInstance").invoke(null);
        inject = cls.getMethod("injectInputEvent", InputEvent.class, int.class);
        x = Float.parseFloat(args[1]); y = Float.parseFloat(args[2]);
        downTime = SystemClock.uptimeMillis();
        emit(MotionEvent.ACTION_HOVER_ENTER, 0, 0, 0);
        emit(MotionEvent.ACTION_HOVER_MOVE, 0, 0, 0);
        if (args[0].equals("move")) return;
        if (args[0].equals("wheel")) { emit(MotionEvent.ACTION_SCROLL, 0, 0, -1); return; }
        int button = Integer.parseInt(args[0]);
        emit(MotionEvent.ACTION_DOWN, button, 0, 0);
        emit(MotionEvent.ACTION_BUTTON_PRESS, button, button, 0);
        emit(MotionEvent.ACTION_BUTTON_RELEASE, 0, button, 0);
        emit(MotionEvent.ACTION_UP, 0, 0, 0);
        emit(MotionEvent.ACTION_HOVER_MOVE, 0, 0, 0);
    }
}
